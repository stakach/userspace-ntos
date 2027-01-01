//! #1444: a virtio device writes to the addresses it is given without asking an IOMMU. A window
//! with translated addresses would let it overwrite whatever lies there.

mod compiled_module;

#[test]
fn a_device_without_an_iommu_gets_its_window_where_the_memory_is() {
    compiled_module::run("pci-dma-memory", &[], SUPPORT,
        include_str!("../../../components/ntos-executive/src/hosted_pci_dma_memory.rs"), CASES);
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
pub mod nt_status {
    #[derive(Debug, PartialEq)] pub struct NtStatus(pub u8);
    impl NtStatus {
        pub const INSUFFICIENT_RESOURCES: Self = Self(1);
        pub const UNSUCCESSFUL: Self = Self(2);
    }
}
pub mod nt_pnp {
    pub struct PciDevice { pub direct: bool }
    impl PciDevice { pub fn addresses_memory_directly(&self) -> bool { self.direct } }
}
pub mod hosted_pnp_context {
    #[derive(Default)] pub struct HostedPnpContextOwner { pub aliases: Vec<u64>, pub frames: Vec<u64> }
    impl HostedPnpContextOwner {
        pub fn reserve_alias_caps(&mut self, _: usize) -> bool { true }
        pub fn reserve_root_frames(&mut self, _: usize) -> bool { true }
        pub fn adopt_alias_cap(&mut self, cap: u64, _: bool) { self.aliases.push(cap); }
        pub fn adopt_root_frame(&mut self, cap: u64, _: bool) { self.frames.push(cap); }
    }
}
pub const CAP_INIT_UNTYPED: u64 = 20;
pub const HOSTED_PCI_DMA_WINDOW_LEN: u64 = 0x1f_0000;
pub const OBJ_UNTYPED: u64 = 0;
pub const OBJ_X86_4K_PAGE: u64 = 1;
pub const PAGING_BITS: u32 = 12;
thread_local! {
    pub static NEXT_SLOT: Cell<u64> = const { Cell::new(100) };
    pub static FREED: RefCell<Vec<u64>> = const { RefCell::new(Vec::new()) };
    /// (untyped, object, size, slot)
    pub static MADE: RefCell<Vec<(u64, u64, u32, u64)>> = const { RefCell::new(Vec::new()) };
    /// How many objects the machine can still make.
    pub static LEFT: Cell<u64> = const { Cell::new(u64::MAX) };
    pub static HOLE_AT: Cell<u64> = const { Cell::new(u64::MAX) };
}
pub fn try_alloc_slot() -> Option<u64> { try_alloc_slot_run(1) }
pub fn try_alloc_slot_run(count: u64) -> Option<u64> { Some(NEXT_SLOT.replace(NEXT_SLOT.get() + count)) }
pub unsafe fn recycle_deleted_root_slot(slot: u64) { FREED.with_borrow_mut(|freed| freed.push(slot)); }
pub unsafe fn untyped_retype_from_r(untyped: u64, object: u64, bits: u32, _: u32, slot: u64) -> u64 {
    if LEFT.get() == 0 { return 10; }
    LEFT.set(LEFT.get() - 1);
    MADE.with_borrow_mut(|made| made.push((untyped, object, bits, slot)));
    0
}
pub unsafe fn get_frame_paddr_checked(slot: u64) -> Result<u64, u32> {
    let index = slot - 101;
    Ok(0x2000_0000 + index * 0x1000 + u64::from(index >= HOLE_AT.get()) * 0x1000)
}
pub fn hosted_pci_request_id(_: &nt_pnp::PciDevice) -> u64 { 0 }
pub fn print_str(_: &[u8]) {}
pub fn print_u64(_: u64) {}
pub fn print_hex_u64(_: u64) {}
"#;

const CASES: &str = r#"
use hosted_pnp_context::HostedPnpContextOwner;
use nt_pnp::PciDevice;
use nt_status::NtStatus;

/// One test: the low memory is found once.
#[test]
fn the_window_and_its_address() {
    unsafe {
        let mut owner = HostedPnpContextOwner::default();
        assert_eq!(module::allocate(&mut owner, &PciDevice { direct: true }, 4, 0x1000),
            Err(NtStatus::INSUFFICIENT_RESOURCES), "never at a translated address");
        assert!(MADE.with_borrow(|made| made.is_empty()));

        let choose = |blocks: &[(u64, u64, u32)]| module::choose_low_ram(blocks.iter().copied());
        assert_eq!(choose(&[(20, 0x2000_0000, 29), (54, 0x1_0000_0000, 29), (55, 0x2000_0000, 20)]),
            None, "root's own memory, above 4 GiB, and smaller than a window");
        assert_eq!(choose(&[(53, 0x3000_0000, 24), (54, 0x2000_0000, 21)]), Some(53),
            "the largest, when none has enough");
        assert_eq!(choose(&[(51, 0x3000_0000, 24), (52, 0x4000_0000, 29), (53, 0xfc00_0000, 26)]),
            Some(53), "the smallest with enough; it may end at 4 GiB");

        // Behind the IOMMU, any memory will do.
        let (first, address) = module::allocate(&mut owner, &PciDevice { direct: false }, 4, 0x1000).unwrap();
        assert_eq!((first, address), (100, 0x1000));
        assert_eq!(MADE.take(), (100..104).map(|slot| (20, 1, 12, slot)).collect::<Vec<_>>());
        assert_eq!((owner.frames.len(), owner.aliases.len()), (4, 0));

        NEXT_SLOT.set(100);
        let mut owner = HostedPnpContextOwner::default();
        let (first, address) = module::allocate(&mut owner, &PciDevice { direct: true }, 3, 0x1000).unwrap();
        assert_eq!((first, address), (101, 0x2000_0000));
        assert_eq!(MADE.take(), [(53, 0, 21, 100), (100, 1, 12, 101), (100, 1, 12, 102), (100, 1, 12, 103)]);
        assert_eq!((owner.aliases, owner.frames), (vec![100], vec![101, 102, 103]));

        NEXT_SLOT.set(100);
        HOLE_AT.set(2);
        assert_eq!(module::allocate(&mut Default::default(), &PciDevice { direct: true }, 3, 0x1000),
            Err(NtStatus::UNSUCCESSFUL), "memory that is not in one piece");
        HOLE_AT.set(u64::MAX);

        // What was made stays with the owner, and the other slots are free again.
        NEXT_SLOT.set(100);
        LEFT.set(2);
        let mut owner = HostedPnpContextOwner::default();
        assert_eq!(module::allocate(&mut owner, &PciDevice { direct: true }, 3, 0x1000),
            Err(NtStatus::INSUFFICIENT_RESOURCES));
        assert_eq!((owner.aliases, owner.frames), (vec![100], vec![101]));
        assert_eq!(FREED.take(), [102, 103]);
    }
}
"#;
