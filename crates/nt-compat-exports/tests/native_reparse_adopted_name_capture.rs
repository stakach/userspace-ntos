//! A reparse cannot copy another live name after exact CREATE replacement adoption.
#[path = "support/create_name_fixture.rs"]
mod create_name_fixture;
const REPARSE: &str = include_str!("../../../components/ntos-executive/src/hosted_reparse_name.rs");
#[test]
fn adopted_reparse_name_keeps_physical_generation() {
    let fixture = format!("{HARNESS}\nmod native {{\n{REPARSE}\n}}\n{CASES}");
    create_name_fixture::run(&fixture);
}
const HARNESS: &str = r#"
use std::{
    ptr::{read_unaligned, write_unaligned},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
const STATUS_INSUFFICIENT_RESOURCES: i32 = -1;
const STATUS_INVALID_HANDLE: i32 = -2;
const WDM_X64_FILE_OBJECT_SIZE: usize = 0x100;
const IO_MANAGER_COMPONENT_ID: u64 = 4;
const FO: u64 = 0x1000;
const NAME: u64 = 0x2000;
const FOREIGN: u64 = 0x3000;
#[derive(Clone, Copy, PartialEq, Eq)]
struct ClientId(u64);
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileId(u64);
#[derive(Clone, Copy)]
struct DriverInstance {
    exec_pool_va: u64,
}
mod nt_io_manager {
    #[derive(Clone, Copy, PartialEq, Eq)]
    pub struct DeviceId(pub u64);
    pub const WDM_X64_IO_TYPE_FILE: i16 = 5;
    pub mod source_irp_auxiliary {
        #[derive(Clone, Copy)]
        pub struct SourcePoolAllocationIdentity {
            pub component_address: u64,
            pub capacity: u64,
            pub pool_generation: u64,
        }
    }
}
use nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity;
#[derive(Clone, Copy, Debug)]
struct Status;
impl Status {
    fn raw(self) -> i32 {
        -3
    }
}
struct Record {
    client_id: ClientId,
    device_id: nt_io_manager::DeviceId,
}
#[derive(Clone, Copy)]
struct Identity;
impl Identity {
    fn domain(self) -> u64 {
        7
    }
    fn address(self) -> u64 {
        FO
    }
    fn binding_generation(self) -> u64 {
        3
    }
}
struct Lease;
struct Io;
fn io_manager_mut() -> Io {
    Io
}
static LEASES: AtomicU64 = AtomicU64::new(0);
static RELEASE: AtomicU64 = AtomicU64::new(0);
impl Io {
    fn file(&self, _: FileId) -> Option<Record> {
        Some(Record {
            client_id: ClientId(IO_MANAGER_COMPONENT_ID),
            device_id: nt_io_manager::DeviceId(9),
        })
    }
    fn hosted_file_identities(&self, _: FileId) -> Result<Vec<Identity>, Status> {
        Ok(vec![Identity])
    }
    fn lease_hosted_file_identity(&self, _: Identity) -> Result<Lease, Status> {
        LEASES.fetch_add(1, Ordering::Relaxed);
        Ok(Lease)
    }
    fn release_hosted_file_publication(&self, _: &mut Lease) -> Result<(), Status> {
        RELEASE.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}
fn hosted_driver_device_route_by_device_id(_: u64) -> Option<(usize, u64, u64)> {
    Some((2, 0, 0))
}
struct Binding {
    projection_instance: usize,
}
fn hosted_device_binding_by_device_id(_: u64) -> Option<Binding> {
    None
}
fn instance(_: usize) -> Option<DriverInstance> {
    Some(DriverInstance { exec_pool_va: 0 })
}
fn instance_domain_identity(_: DriverInstance) -> Option<u64> {
    Some(7)
}
static mut OBJECT: [u8; WDM_X64_FILE_OBJECT_SIZE] = [0; WDM_X64_FILE_OBJECT_SIZE];
static TRUSTED: [u16; 3] = [92, 65, 66];
static OTHER: [u16; 3] = [92, 67, 68];
unsafe fn hosted_pool_allocation_exec_va(_: u64, a: u64, n: u64) -> Option<u64> {
    match a {
        FO if n <= WDM_X64_FILE_OBJECT_SIZE as u64 => Some(std::ptr::addr_of!(OBJECT) as u64),
        NAME if n <= 6 => Some(TRUSTED.as_ptr() as u64),
        FOREIGN if n <= 6 => Some(OTHER.as_ptr() as u64),
        _ => None,
    }
}
unsafe fn hosted_instance_pool_allocation_is_free_unlocked(
    _: DriverInstance,
    a: u64,
) -> Option<bool> {
    matches!(a, FO | NAME | FOREIGN).then_some(false)
}
unsafe fn hosted_instance_pool_allocation_exec_if_live(
    inst: DriverInstance,
    a: u64,
    n: u64,
) -> Option<u64> {
    hosted_pool_allocation_exec_va(inst.exec_pool_va, a, n)
}
static ADOPTED: AtomicBool = AtomicBool::new(false);
static PENDING: AtomicBool = AtomicBool::new(false);
static LOCKED: AtomicBool = AtomicBool::new(false);
mod hosted_device_allocations {
    use super::*;
    pub unsafe fn with_reparse_file_storage<T>(
        _: DriverInstance,
        file: u64,
        address: u64,
        generation: u64,
        copy: impl FnOnce(
            SourcePoolAllocationIdentity,
            Option<SourcePoolAllocationIdentity>,
        ) -> Result<T, u32>,
    ) -> Result<T, u32> {
        assert_eq!((file, address, generation), (5, FO, 3));
        assert!(LEASES.load(Ordering::Relaxed) > RELEASE.load(Ordering::Relaxed));
        if PENDING.load(Ordering::Relaxed) {
            return Err(0xc0000278);
        }
        LOCKED.store(true, Ordering::Relaxed);
        let r = copy(
            SourcePoolAllocationIdentity {
                component_address: FO,
                capacity: WDM_X64_FILE_OBJECT_SIZE as u64,
                pool_generation: 11,
            },
            ADOPTED
                .load(Ordering::Relaxed)
                .then_some(SourcePoolAllocationIdentity {
                    component_address: NAME,
                    capacity: 6,
                    pool_generation: 12,
                }),
        );
        LOCKED.store(false, Ordering::Relaxed);
        r
    }
}
fn init(a: u64, adopted: bool, pending: bool) {
    unsafe {
        let p = std::ptr::addr_of_mut!(OBJECT).cast::<u8>();
        write_unaligned(p.cast::<i16>(), 5);
        write_unaligned(p.add(2).cast::<u16>(), WDM_X64_FILE_OBJECT_SIZE as u16);
        write_unaligned(p.add(0x58).cast::<u16>(), 6);
        write_unaligned(p.add(0x5a).cast::<u16>(), 6);
        write_unaligned(p.add(0x60).cast::<u64>(), a)
    }
    ADOPTED.store(adopted, Ordering::Relaxed);
    PENDING.store(pending, Ordering::Relaxed);
    LEASES.store(0, Ordering::Relaxed);
    RELEASE.store(0, Ordering::Relaxed)
}
"#;
const CASES: &str = r#"
#[test]
fn adopted_name_cannot_copy_live_foreign_pointer() {
    init(FOREIGN, true, false);
    assert!(unsafe { native::capture(5, 9) }.is_err());
    assert_eq!(RELEASE.load(Ordering::Relaxed), 1)
}
#[test]
fn pending_adoption_cannot_expose_name() {
    init(NAME, true, true);
    assert!(unsafe { native::capture(5, 9) }.is_err());
    assert_eq!(RELEASE.load(Ordering::Relaxed), 1)
}
#[test]
fn accepted_exact_adopted_and_ordinary_name_capture() {
    init(NAME, true, false);
    assert_eq!(unsafe { native::capture(5, 9) }.unwrap(), TRUSTED);
    assert_eq!(RELEASE.load(Ordering::Relaxed), 1);
    init(FOREIGN, false, false);
    assert_eq!(unsafe { native::capture(5, 9) }.unwrap(), OTHER);
    assert_eq!(RELEASE.load(Ordering::Relaxed), 1)
}
"#;
