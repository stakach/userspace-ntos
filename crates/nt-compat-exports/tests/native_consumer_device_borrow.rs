//! #1476: `btrfs.sys` has its own copy of the PDO it reported, then opens that device by name.
//! The opened File uses the copy that the driver has; nothing registers the device a second time.
use nt_io_manager::{
    CreateOptions, DeviceCharacteristics, DeviceFlags, DeviceId, DeviceType, FileId,
    HostedDevicePointerRegistration, HostedDomainIdentity, IoManager, MockDriverBackend,
    MockObjectPort, ShareAccess,
};
use nt_types::{AccessMask, NtPath};
use std::cell::Cell;

#[allow(dead_code, clippy::undocumented_unsafe_blocks)]
#[path = "../../../components/ntos-executive/src/hosted_consumer_device_objects.rs"]
mod devices;

const STATUS_ACCESS_DENIED: i32 = nt_status::NtStatus::ACCESS_DENIED.raw();
const STATUS_INVALID_DEVICE_REQUEST: i32 = nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw();
const STATUS_INVALID_HANDLE: i32 = nt_status::NtStatus::INVALID_HANDLE.raw();
const STATUS_INVALID_PARAMETER: i32 = nt_status::NtStatus::INVALID_PARAMETER.raw();
const STATUS_INSUFFICIENT_RESOURCES: i32 = nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw();
const FSD_POOL_VADDR: u64 = 0;
const OWN_COPY: u64 = 0x7000;

type Io = IoManager<MockObjectPort>;
#[derive(Clone, Copy)]
struct DriverInstance {
    exec_pool_va: u64,
    pml4: u64,
    domain: HostedDomainIdentity,
}
thread_local! {
    static IO: Cell<*mut Io> = const { Cell::new(std::ptr::null_mut()) };
    static DRIVER: Cell<Option<DriverInstance>> = const { Cell::new(None) };
}
fn io_manager_mut() -> &'static mut Io {
    // SAFETY: one test, one boxed manager; no borrow spans a call of the module.
    unsafe { IO.with(Cell::get).as_mut().unwrap() }
}
fn instance(index: usize) -> Option<DriverInstance> {
    DRIVER.with(Cell::get).filter(|_| index == 0)
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(inst.domain)
}
// The driver has a copy already, so the module may not make one.
fn hosted_instance_pool_alloc(_: DriverInstance, _: u64) -> Option<u64> {
    panic!("a second copy of the device")
}
fn hosted_instance_pool_free_unlocked(_: DriverInstance, _: u64) -> bool {
    unreachable!()
}
fn hosted_instance_pool_allocation_is_free_unlocked(_: DriverInstance, _: u64) -> Option<bool> {
    unreachable!()
}
fn hosted_pool_allocation_exec_va(_: u64, _: u64, _: u64) -> Option<u64> {
    unreachable!()
}
unsafe fn read_volatile(_: *const u64) -> u64 {
    unreachable!()
}
struct PublicationError {
    status: nt_status::NtStatus,
    cleanup_unbound: bool,
}
impl PublicationError {
    fn accepted_registration(&self) -> Option<HostedDevicePointerRegistration> {
        unreachable!()
    }
}
fn register_hosted_device_projection(
    _: DriverInstance,
    _: HostedDomainIdentity,
    _: u64,
    _: DeviceId,
) -> Result<HostedDevicePointerRegistration, PublicationError> {
    unreachable!()
}
mod hosted_device_allocations {
    use super::*;
    use nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity;
    use nt_status::NtStatus;
    pub fn capture_allocation(
        _: DriverInstance,
        _: u64,
    ) -> Result<SourcePoolAllocationIdentity, NtStatus> {
        unreachable!()
    }
    pub fn protect_allocation_exact(
        _: DriverInstance,
        _: u64,
        _: Option<SourcePoolAllocationIdentity>,
    ) -> Result<(), NtStatus> {
        unreachable!()
    }
    pub fn protects_allocation(_: DriverInstance, _: u64) -> bool {
        unreachable!()
    }
    pub fn accepted_registration(
        _: DriverInstance,
        _: u64,
    ) -> Result<Option<HostedDevicePointerRegistration>, NtStatus> {
        unreachable!()
    }
    pub fn admit_retirement(
        _: DriverInstance,
        _: u64,
        _: Option<HostedDevicePointerRegistration>,
    ) -> Result<(), NtStatus> {
        unreachable!()
    }
    pub fn finish_retirement(_: ()) -> Result<(), NtStatus> {
        unreachable!()
    }
    pub fn retire_canonical_pointer(
        _: &mut Io,
        _: HostedDevicePointerRegistration,
    ) -> Result<(), NtStatus> {
        unreachable!()
    }
}

#[test]
fn an_opened_file_shares_the_copy_that_the_driver_has() {
    let mut io = Box::new(Io::new(MockObjectPort::new()));
    let client = io.register_client();
    let driver = io
        .create_driver(
            &NtPath::parse_str(r"\Driver\Bus").unwrap(),
            Box::new(MockDriverBackend::new()),
        )
        .unwrap();
    let path = NtPath::parse_str(r"\Device\Reported").unwrap();
    let device = io
        .create_device(
            driver,
            Some(&path),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::empty(),
            0,
        )
        .unwrap();
    let mut open = || {
        let handle = io
            .open(client, &path, AccessMask::GENERIC_READ, ShareAccess::READ,
                CreateOptions::empty(), 0)
            .unwrap();
        io.reference_open_file_details(client, handle, AccessMask::empty()).unwrap().0
    };
    let files: [FileId; 2] = [open(), open()];
    let domain = io.register_hosted_domain();
    let own = io.bind_hosted_device_pointer(domain, OWN_COPY, device).unwrap();
    IO.with(|cell| cell.set(&mut *io));
    DRIVER.with(|cell| cell.set(Some(DriverInstance { exec_pool_va: 1, pml4: 2, domain })));

    // SAFETY: the boundaries above own no memory that the module could reach.
    unsafe {
        let mut owners = files.map(|file| {
            devices::acquire_device(0, domain, file, device, || panic!("a second copy")).unwrap()
        });
        for owner in &owners {
            assert_eq!(owner.registration(), own);
        }
        // Each File keeps the copy; the last one lets the driver's owner retire it.
        for owner in &mut owners {
            assert!(io_manager_mut().retire_hosted_device_pointer(own).is_err());
            devices::release_device(owner).unwrap();
        }
        io_manager_mut().retire_hosted_device_pointer(own).unwrap();
    }
}
