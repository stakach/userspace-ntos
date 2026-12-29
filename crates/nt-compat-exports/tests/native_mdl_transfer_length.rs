//! #1382: cdrom.sys describes its 64 KiB buffer with one MDL and asks for 65520 bytes. The transfer
//! was refused because the two lengths differ. Runs the production lookup of a transfer's MDL.

mod compiled_module;

const LEDGER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_source_irp_ledger.rs");

#[test]
fn a_transfer_may_use_a_part_of_its_mdl() {
    let lookup = LEDGER.split_once("unsafe fn mdl_identity_unlocked(").unwrap().1
        .split_once("\nunsafe fn mdl_identity_matches_unlocked(").unwrap().0;
    let module = format!("use super::*;\npub unsafe fn mdl_identity_unlocked({lookup}");
    compiled_module::run("mdl-transfer-length", &["nt_mdl"], SUPPORT, &module, CASES);
}

const SUPPORT: &str = r##"
use core::ptr::read_unaligned;
pub const FSD_POOL_VADDR: u64 = 0x10_0000;
pub type HostedDomainIdentity = ();
#[derive(Clone, Copy)] pub struct DriverInstance { pub exec_pool_va: u64 }
#[derive(Clone, Copy, Debug, PartialEq)] pub struct Pool { pub capacity: u64 }
#[derive(Debug, PartialEq)]
pub struct SourceMdlAllocationIdentity { pub pool: Pool, pub registry_generation: u32 }
pub unsafe fn exact_pool_identity_unlocked(_: DriverInstance, _: u64, _: u64) -> Option<Pool> {
    Some(Pool { capacity: 0x100 })
}
pub fn hosted_mdl_key(_: (), mdl: u64) -> Option<nt_mdl::MdlKey> { nt_mdl::MdlKey::new(1, 1, mdl) }
pub mod hosted_mdl_registration {
    pub unsafe fn adopt_built_unlocked(_: super::DriverInstance, _: nt_mdl::MdlKey) -> Result<(), ()> { Ok(()) }
}
pub const BUFFER: u64 = 0x8000;
pub const DESCRIBED: u32 = 0x1_0000;
pub struct Registry;
impl Registry {
    pub fn id_for(&self, _: nt_mdl::MdlKey) -> Option<u64> { Some(1) }
    pub fn byte_count(&self, _: u64) -> Option<u32> { Some(DESCRIBED) }
    pub fn is_locked(&self, _: u64) -> bool { true }
    pub fn virtual_address(&self, _: u64) -> Option<u64> { Some(BUFFER) }
    pub fn generation(&self, _: u64) -> Option<u32> { Some(3) }
    pub fn is_partial_key(&self, _: nt_mdl::MdlKey) -> bool { false }
    pub fn allocated_bytes_for_key(&self, _: nt_mdl::MdlKey) -> Option<u16> { None }
}
pub unsafe fn hosted_mdl_registry_mut() -> Registry { Registry }
"##;

const CASES: &str = r##"
unsafe fn find(byte_count: u32, transfer: u32) -> Option<u64> {
    let mut mdl = [0u64; 6];
    let at = mdl.as_mut_ptr() as u64;
    let write16 = |offset: u64, value: i16| ((at + offset) as *mut i16).write_unaligned(value);
    write16(nt_mdl::MDL_OFF_SIZE, 176);
    write16(nt_mdl::MDL_OFF_FLAGS, nt_mdl::MDL_MAPPED_TO_SYSTEM_VA | nt_mdl::MDL_SOURCE_IS_NONPAGED_POOL);
    ((at + nt_mdl::MDL_OFF_MAPPED_SYSTEM_VA) as *mut u64).write_unaligned(BUFFER);
    ((at + nt_mdl::MDL_OFF_START_VA) as *mut u64).write_unaligned(BUFFER);
    ((at + nt_mdl::MDL_OFF_BYTE_COUNT) as *mut u32).write_unaligned(byte_count);
    module::mdl_identity_unlocked(DriverInstance { exec_pool_va: at }, (), FSD_POOL_VADDR, transfer)
        .map(|(_, address)| address)
}

#[test]
fn a_part_the_whole_and_too_much() {
    unsafe {
        assert_eq!(find(DESCRIBED, 65520), Some(BUFFER));
        assert_eq!(find(DESCRIBED, DESCRIBED), Some(BUFFER));
        assert_eq!(find(DESCRIBED, DESCRIBED + 1), None);
        // The driver changed the length after it was registered.
        assert_eq!(find(65520, 65520), None);
    }
}
"##;
