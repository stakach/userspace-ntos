//! #620: drivers build and free about 160,000 MDLs per boot, nearly all over their own pool and
//! without root ever using them. A driver now fills in the PFNs of its pool pages itself, once
//! root has named their frames. Root makes a row for such an MDL when it first uses it, from its
//! own frame records.

use nt_mdl::{
    MdlKey, MdlRegistry, MDL_OFF_BYTE_COUNT, MDL_OFF_BYTE_OFFSET, MDL_OFF_FLAGS, MDL_OFF_SIZE,
    MDL_OFF_START_VA, MDL_PARTIAL, MDL_SIZE, MDL_SOURCE_IS_NONPAGED_POOL,
};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};

const FSD_POOL_VADDR: u64 = 0x1000_e800_000;
const FSD_POOL_FRAMES: u64 = 16;
const SLOTS: usize = 3;
const FRAME: u64 = 0x7_0000_0000;

#[repr(C, align(16))]
struct Mdl([u8; MDL_SIZE + SLOTS * 8]);

impl Mdl {
    fn new(address: u64, length: u32) -> Self {
        let mut mdl = Self([0; MDL_SIZE + SLOTS * 8]);
        mdl.put(MDL_OFF_SIZE, &(mdl.0.len() as i16).to_le_bytes());
        mdl.put(MDL_OFF_START_VA, &(address & !0xfff).to_le_bytes());
        mdl.put(MDL_OFF_BYTE_OFFSET, &((address & 0xfff) as u32).to_le_bytes());
        mdl.put(MDL_OFF_BYTE_COUNT, &length.to_le_bytes());
        mdl
    }
    fn put(&mut self, offset: u64, bytes: &[u8]) {
        self.0[offset as usize..][..bytes.len()].copy_from_slice(bytes);
    }
    fn flags(mut self, flags: i16) -> Self {
        self.put(MDL_OFF_FLAGS, &flags.to_le_bytes());
        self
    }
    fn at(&mut self) -> u64 {
        self.0.as_mut_ptr() as u64
    }
    fn pfns(&self) -> [u64; SLOTS] {
        std::array::from_fn(|i| u64::from_le_bytes(self.0[MDL_SIZE + i * 8..][..8].try_into().unwrap()))
    }
    /// What root's build writes into the descriptor.
    fn name_frames(&mut self, pfns: &[u64]) {
        for (index, pfn) in pfns.iter().enumerate() {
            self.put((MDL_SIZE + index * 8) as u64, &pfn.to_le_bytes());
        }
    }
}

thread_local! {
    static PRIVATE: Cell<Option<u64>> = const { Cell::new(Some(0x100)) };
    static TABLES: RefCell<Vec<Box<[u64]>>> = const { RefCell::new(Vec::new()) };
    static NO_POOL: Cell<bool> = const { Cell::new(false) };
}

unsafe fn pool_private_capacity(_: u64) -> Option<u64> {
    PRIVATE.get()
}
unsafe fn pool_alloc(bytes: u64) -> u64 {
    if NO_POOL.get() {
        return 0;
    }
    let mut table = vec![u64::MAX; bytes as usize / 8].into_boxed_slice();
    let address = table.as_mut_ptr() as u64;
    TABLES.with_borrow_mut(|tables| tables.push(table));
    address
}
unsafe fn pool_free(_: u64) {
    unreachable!("one thread makes one table")
}

#[path = "../../../components/ntos-executive/src/hosted_mdl_pool_pages.rs"]
mod hosted_mdl_pool_pages;
use hosted_mdl_pool_pages::{build, learn};

#[test]
fn a_page_that_root_named_needs_no_root_again() {
    let cell = AtomicU64::new(0);
    let page = FSD_POOL_VADDR + 0x3000;
    let mut first = Mdl::new(page + 0x800, 0x1000);
    unsafe {
        assert!(!build(&cell, first.at()), "nothing is known yet");
        assert_eq!(first.pfns(), [0; SLOTS]);
        first.name_frames(&[0x70003, 0x70009]);
        learn(&cell, first.at());

        let mut again = Mdl::new(page + 0xff0, 0x20);
        assert!(build(&cell, again.at()));
        assert_eq!(again.pfns(), [0x70003, 0x70009, 0]);
        // One unknown page is enough to ask.
        let mut longer = Mdl::new(page + 0x1ff0, 0x20);
        assert!(!build(&cell, longer.at()));
        assert_eq!(longer.pfns(), [0; SLOTS], "nothing is written before every page is known");
    }
    assert_eq!(TABLES.with_borrow(Vec::len), 1);
}

#[test]
fn root_builds_what_it_knows_and_what_is_not_pool() {
    let cell = AtomicU64::new(0);
    let mut mdl = Mdl::new(FSD_POOL_VADDR, 0x10);
    unsafe {
        mdl.name_frames(&[0x70000]);
        learn(&cell, mdl.at());
        assert!(build(&cell, mdl.at()));
        // Root has records of the block, or the block is smaller than the MDL says.
        for capacity in [None, Some(MDL_SIZE as u64)] {
            PRIVATE.set(capacity);
            assert!(!build(&cell, mdl.at()));
        }
        PRIVATE.set(Some(0x100));
        for address in [FSD_POOL_VADDR - 0x1000, FSD_POOL_VADDR + FSD_POOL_FRAMES * 0x1000] {
            let mut outside = Mdl::new(address, 0x10);
            outside.name_frames(&[0x1234]);
            learn(&cell, outside.at());
            assert!(!build(&cell, outside.at()), "{address:#x}");
        }
        assert!(!build(&cell, Mdl::new(FSD_POOL_VADDR, 0).at()));
    }
}

#[test]
fn without_memory_for_the_table_root_goes_on_building() {
    let cell = AtomicU64::new(0);
    NO_POOL.set(true);
    let mut mdl = Mdl::new(FSD_POOL_VADDR, 0x10);
    mdl.name_frames(&[0x70000]);
    unsafe {
        learn(&cell, mdl.at());
        assert!(!build(&cell, mdl.at()));
    }
    assert_eq!(cell.load(Ordering::Relaxed), 0);
}

// Root's side. The driver's pool holds the descriptor at its start.

const STATUS_INVALID_PARAMETER: i32 = 0xc000_000du32 as i32;

#[derive(Clone, Copy)]
struct DriverInstance {
    exec_pool_va: u64,
}
struct Guard;
unsafe fn hosted_instance_pool_lock(_: u64) -> Option<Guard> {
    Some(Guard)
}
type ExecutivePoolLockGuard = Guard;
thread_local! {
    static REGISTRY: Cell<*mut MdlRegistry> = Cell::new(Box::into_raw(Box::new(MdlRegistry::new())));
}
unsafe fn hosted_mdl_registry_mut() -> &'static mut MdlRegistry {
    &mut *REGISTRY.get()
}
struct Status(i32);
impl Status {
    fn raw(self) -> i32 {
        self.0
    }
}
fn hosted_mdl_status(_: nt_mdl::MdlError) -> Status {
    Status(STATUS_INVALID_PARAMETER)
}
use std::ptr::read_unaligned;

mod locked_pages {
    pub unsafe fn release(_: nt_mdl::MdlKey) -> Result<bool, u32> {
        Ok(false)
    }
}
mod hosted_source_irp_ledger {
    pub struct Block {
        pub capacity: u64,
        pub pool_generation: u64,
    }
    pub unsafe fn exact_pool_identity_unlocked(
        _: super::DriverInstance,
        address: u64,
        _: u64,
    ) -> Option<Block> {
        (address == super::FSD_POOL_VADDR).then_some(Block { capacity: 0x100, pool_generation: 9 })
    }
}
mod hosted_mdl_pfn {
    pub unsafe fn populate_pool(
        _: super::DriverInstance,
        header: u64,
        allocated: u16,
    ) -> Result<u64, nt_mdl::pfn::PfnError> {
        assert_eq!(usize::from(allocated), nt_mdl::MDL_SIZE + super::SLOTS * 8);
        let start = core::ptr::read_unaligned((header + nt_mdl::MDL_OFF_START_VA) as *const u64);
        let page = start
            .checked_sub(super::FSD_POOL_VADDR)
            .filter(|offset| *offset < super::FSD_POOL_FRAMES * 0x1000)
            .ok_or(nt_mdl::pfn::PfnError::Untranslated { page: start })?;
        let pfns = (header + nt_mdl::MDL_SIZE as u64) as *mut u64;
        core::ptr::write_unaligned(pfns, (super::FRAME + page) >> 12);
        Ok(1)
    }
}

#[path = "../../../components/ntos-executive/src/hosted_mdl_registration.rs"]
mod hosted_mdl_registration;
use hosted_mdl_registration::{adopt, adopt_built};

fn key() -> MdlKey {
    MdlKey::new(3, 4, FSD_POOL_VADDR).unwrap()
}

fn locked() -> Option<bool> {
    let registry = unsafe { hosted_mdl_registry_mut() };
    registry.id_for(key()).map(|id| registry.is_locked(id))
}

#[test]
fn the_row_of_a_driver_built_mdl_has_roots_frames() {
    let mut mdl = Mdl::new(FSD_POOL_VADDR + 0x2010, 0x40).flags(MDL_SOURCE_IS_NONPAGED_POOL);
    mdl.name_frames(&[0xbad]);
    let inst = DriverInstance { exec_pool_va: mdl.at() };
    unsafe {
        assert_eq!(adopt(inst, key()), Ok(()));
        assert_eq!(locked(), Some(false), "a build or a lock follows");
        assert_eq!(adopt_built(inst, key()), Ok(()));
    }
    assert_eq!(locked(), Some(true));
    assert_eq!(mdl.pfns()[0], (FRAME + 0x2000) >> 12, "never what the driver wrote");
}

#[test]
fn an_mdl_that_the_driver_did_not_build_stays_unbuilt() {
    for flags in [0, MDL_PARTIAL | MDL_SOURCE_IS_NONPAGED_POOL] {
        let mut mdl = Mdl::new(FSD_POOL_VADDR + 0x2010, 0x40).flags(flags);
        let inst = DriverInstance { exec_pool_va: mdl.at() };
        assert_eq!(unsafe { adopt_built(inst, key()) }, Ok(()));
        assert_eq!(locked(), Some(false), "{flags:#x}");
    }
}

#[test]
fn a_claim_that_root_cannot_confirm_is_refused() {
    // The range is not in the driver's pool.
    let mut mdl = Mdl::new(0x5000, 0x40).flags(MDL_SOURCE_IS_NONPAGED_POOL);
    let inst = DriverInstance { exec_pool_va: mdl.at() };
    assert_eq!(unsafe { adopt_built(inst, key()) }, Err(STATUS_INVALID_PARAMETER));
    assert_eq!(locked(), Some(false));
}

/// A driver may keep one MDL and initialize it again for each transfer.
#[test]
fn a_descriptor_that_names_another_range_gets_the_frames_of_that_range() {
    let mut mdl = Mdl::new(FSD_POOL_VADDR + 0x2010, 0x40).flags(MDL_SOURCE_IS_NONPAGED_POOL);
    let inst = DriverInstance { exec_pool_va: mdl.at() };
    assert_eq!(unsafe { adopt_built(inst, key()) }, Ok(()));
    let mut again = Mdl::new(FSD_POOL_VADDR + 0x4000, 0x80).flags(MDL_SOURCE_IS_NONPAGED_POOL);
    again.name_frames(&[0xbad]);
    mdl.0 = again.0;
    assert_eq!(unsafe { adopt_built(inst, key()) }, Ok(()));
    assert_eq!(locked(), Some(true));
    assert_eq!(mdl.pfns()[0], (FRAME + 0x4000) >> 12);
}

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

/// Every place that asks whether an MDL is built looks at the driver's own build first.
#[test]
fn every_use_that_needs_a_built_mdl_adopts_it() {
    let at = |source: &str, name: &str| {
        let start = source.find(name).unwrap_or_else(|| panic!("missing {name}"));
        source[start..].to_string()
    };
    let capture = at(LEDGER, "unsafe fn mdl_identity_unlocked(");
    assert!(capture.find("adopt_built_unlocked(inst, key)").unwrap() < capture.find(".is_locked(").unwrap());
    let partial = at(DRIVER, "        HOSTED_MDL_OP_BIND_PARTIAL => {");
    assert!(partial.find("adopt_built(inst, source_key)").unwrap() < partial.find(".is_locked(source_id)").unwrap());
    let unlock = at(DRIVER, "        HOSTED_MDL_OP_UNLOCK => {");
    assert!(unlock.find("adopt_built(inst, key)").unwrap() < unlock.find(".unlock_key(key)").unwrap());
    let shadow = at(DRIVER, "unsafe fn complete_provider_ndis_buffer_allocation(");
    let shadow = &shadow[..shadow.find("\n}\n").unwrap()];
    assert!(shadow.find("adopt_built(provider_inst, key)").unwrap() < shadow.find("register_hosted_provider_ndis_buffer_shadow(").unwrap());
}
