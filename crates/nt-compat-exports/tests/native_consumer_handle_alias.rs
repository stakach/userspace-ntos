//! Execute the consumer adapter with real PM tables, File bindings and projection references.
//! The hosted channel, pool and shared Device owner are test boundaries.
use nt_io_manager::{
    CreateOptions, DeviceCharacteristics, DeviceFlags, DeviceId, DeviceType, FileId,
    HostedDomainIdentity, IoManager, MockDriverBackend, MockObjectPort, ShareAccess,
};
use nt_process::{native_handle::NativeHandleCaller, ProcessManager};
use nt_types::{AccessMask, AccessMode, NtPath};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;

#[allow(dead_code, clippy::undocumented_unsafe_blocks)]
#[path = "../../../components/ntos-executive/src/hosted_consumer_file_objects.rs"]
mod consumer;

const STATUS_SUCCESS: i32 = 0;
const STATUS_ACCESS_DENIED: i32 = nt_status::NtStatus::ACCESS_DENIED.raw();
const STATUS_INVALID_HANDLE: i32 = nt_status::NtStatus::INVALID_HANDLE.raw();
const STATUS_INVALID_PARAMETER: i32 = nt_status::NtStatus::INVALID_PARAMETER.raw();
const STATUS_INVALID_DEVICE_REQUEST: i32 = nt_status::NtStatus::INVALID_DEVICE_REQUEST.raw();
const STATUS_INSUFFICIENT_RESOURCES: i32 = nt_status::NtStatus::INSUFFICIENT_RESOURCES.raw();

type Io = IoManager<MockObjectPort>;
#[derive(Clone, Copy)]
struct DriverInstance {
    exec_pool_va: u64,
    domain: HostedDomainIdentity,
}
thread_local! {
    static DURING_ALLOC: Cell<Option<Box<dyn FnOnce()>>> = const { Cell::new(None) };
    static IO: Cell<*mut Io> = const { Cell::new(std::ptr::null_mut()) };
    static PM: RefCell<ProcessManager> = RefCell::new(ProcessManager::new());
    static DRIVERS: RefCell<Vec<DriverInstance>> = const { RefCell::new(Vec::new()) };
    static POOL: RefCell<BTreeMap<(u64,u64),Box<[u8]>>> = const { RefCell::new(BTreeMap::new()) };
}

fn io_manager_mut() -> &'static mut Io {
    // SAFETY: one serialized test, one boxed manager. No borrow spans an adapter call.
    unsafe { IO.with(Cell::get).as_mut().unwrap() }
}
mod service_sec_image {
    use super::*;
    pub(super) fn with_provider_process_manager<T>(
        operation: impl FnOnce(&mut ProcessManager) -> Result<T, u32>,
    ) -> Result<T, u32> {
        PM.with_borrow_mut(operation)
    }
}
mod spawn_hosts {
    pub(super) struct PumpChannel(pub usize, pub super::NativeHandleCaller);
}
use spawn_hosts::PumpChannel;
mod provider_registry_caller {
    use super::*;
    pub(super) fn resolve(ch: &PumpChannel) -> Result<NativeHandleCaller, u32> {
        Ok(ch.1)
    }
}
fn instance(index: usize) -> Option<DriverInstance> {
    DRIVERS.with_borrow(|rows| rows.get(index).copied())
}
fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(inst.domain)
}
fn instance_for_pump_channel(ch: &PumpChannel, reply: u64) -> Option<(usize, DriverInstance)> {
    (reply == 1).then_some((ch.0, instance(ch.0)?))
}
fn hosted_instance_pool_alloc(inst: DriverInstance, size: u64) -> Option<u64> {
    let mut bytes = vec![0u8; size as usize].into_boxed_slice();
    let address = bytes.as_mut_ptr() as u64;
    POOL.with_borrow_mut(|p| assert!(p.insert((inst.exec_pool_va, address), bytes).is_none()));
    if let Some(callback) = DURING_ALLOC.with(Cell::take) {
        callback();
    }
    Some(address)
}
fn hosted_instance_pool_allocation_exec_if_live(
    inst: DriverInstance,
    address: u64,
    size: u64,
) -> Option<u64> {
    POOL.with_borrow(|p| {
        (p.get(&(inst.exec_pool_va, address))?.len() as u64 >= size).then_some(address)
    })
}
fn free_hosted_instance_pool_allocation_exact(inst: DriverInstance, address: u64) -> bool {
    POOL.with_borrow_mut(|p| p.remove(&(inst.exec_pool_va, address)).is_some())
}
mod hosted_consumer_device_objects {
    use super::*;
    use nt_io_manager::{HostedDevicePointerRegistration, WdmDeviceObjectInit};
    pub(super) struct DeviceOwner(HostedDevicePointerRegistration);
    impl DeviceOwner {
        pub(super) fn registration(&self) -> HostedDevicePointerRegistration {
            self.0
        }
    }
    pub(super) fn acquire_device(
        _: usize,
        domain: HostedDomainIdentity,
        _: FileId,
        device: DeviceId,
        _: &[u16],
        _: WdmDeviceObjectInit,
    ) -> Result<DeviceOwner, i32> {
        let io = io_manager_mut();
        let reg = io
            .bind_hosted_device_pointer(domain, 0x6000, device)
            .unwrap();
        io.reference_hosted_device_pointer(reg).unwrap();
        Ok(DeviceOwner(reg))
    }
    pub(super) fn release_device(owner: &mut DeviceOwner) -> Result<(), i32> {
        io_manager_mut()
            .dereference_hosted_device_pointer(owner.0)
            .unwrap();
        Ok(())
    }
    pub(super) fn redrive() {}
}
fn publish(
    caller: NativeHandleCaller,
    file: FileId,
    device: DeviceId,
    grant: u32,
    flags: u32,
) -> u64 {
    PM.with_borrow_mut(|pm| {
        let mut publication = pm.reserve_native_routed_file_handle(caller, flags).unwrap();
        publication
            .bind(pm, file.raw(), device.raw(), grant)
            .unwrap();
        publication.publish(pm).unwrap()
    })
}
fn close(
    files: &mut nt_io_completion::FileCompletionTable<2>,
    caller: NativeHandleCaller,
    handle: u64,
) {
    let (file, _) =
        PM.with_borrow_mut(|pm| pm.close_native_routed_file_handle(caller, handle).unwrap());
    if files.release_handle(file).unwrap().cleanup_required {
        // SAFETY: the typed PM close committed and this is the canonical final handle.
        unsafe { consumer::last_handle_closed(file).unwrap() }
    }
}

#[test]
fn canonical_file_aliases_share_only_the_body_and_retire_on_final_close() {
    let mut io = Box::new(Io::new(MockObjectPort::new()));
    let client = io.register_client();
    let driver = io
        .create_driver(
            &NtPath::parse_str(r"\Driver\Alias").unwrap(),
            Box::new(MockDriverBackend::new()),
        )
        .unwrap();
    let path = NtPath::parse_str(r"\Device\Alias").unwrap();
    let device = io
        .create_device(
            driver,
            Some(&path),
            DeviceType::UNKNOWN,
            DeviceCharacteristics::empty(),
            DeviceFlags::BUFFERED_IO,
            0,
        )
        .unwrap();
    let mut open = || {
        let h = io
            .open(
                client,
                &path,
                AccessMask::GENERIC_READ,
                ShareAccess::READ,
                CreateOptions::empty(),
                0,
            )
            .unwrap();
        io.reference_open_file_details(client, h, AccessMask::empty())
            .unwrap()
            .0
    };
    let file = open();
    let sibling = open();
    let cancelled = open();
    let domain = io.register_hosted_domain();
    let other = io.register_hosted_domain();
    DRIVERS.with_borrow_mut(|v| {
        v.extend([
            DriverInstance {
                exec_pool_va: 1,
                domain,
            },
            DriverInstance {
                exec_pool_va: 2,
                domain: other,
            },
        ])
    });
    IO.with(|cell| cell.set(&mut *io));
    let caller = PM.with_borrow_mut(|pm| {
        let system = pm.create_process("system", None, None);
        let initial = pm.create_thread(system, 0, 0, true).unwrap();
        pm.designate_initial_system(system, initial).unwrap();
        let pid = pm.create_process("client", None, None);
        let thread = pm.create_thread(pid, 0, 0, false).unwrap();
        pm.capture_native_handle_caller(pm.thread_lifetime(thread).unwrap(), AccessMode::KernelMode)
            .unwrap()
    });
    let mut files = nt_io_completion::FileCompletionTable::<2>::new();
    files.insert_file(file.raw(), device.raw(), false).unwrap();
    files
        .insert_file(sibling.raw(), device.raw(), false)
        .unwrap();
    let first = publish(caller, file, device, 3, 0);
    files.retain_handle(file.raw()).unwrap();
    let alias = publish(caller, file, device, 1, 2);
    files.retain_handle(file.raw()).unwrap();
    let late = publish(caller, file, device, 2, 0);
    let distinct = publish(caller, sibling, device, 1, 0);
    let a = PumpChannel(0, caller);
    let b = PumpChannel(1, caller);
    // SAFETY: only this test accesses the native global rows. Both channel endpoints and the
    // backing allocations remain live until the last pointer and publication lease retire.
    unsafe {
        let reference = |ch, handle, access| consumer::reference_handle(ch, 1, handle, access, 1);
        let (status, ptr, grant, attributes) = reference(&a, first, 3);
        assert_eq!((status, grant, attributes), (0, 3, 0));
        assert_ne!(ptr, 0);
        assert_eq!(reference(&a, alias, 2), (STATUS_ACCESS_DENIED, 0, 0, 0));
        assert_eq!(reference(&a, alias, 1), (0, ptr, 1, 2));
        let (ok, foreign, _, _) = reference(&b, alias, 1);
        assert_eq!(ok, 0);
        assert_ne!(foreign, ptr);
        assert_eq!(
            consumer::reference_pointer(&b, 1, ptr),
            (STATUS_INVALID_PARAMETER, 0)
        );
        let (ok, second, _, _) = reference(&a, distinct, 1);
        assert_eq!(ok, 0);
        assert_ne!(second, ptr);
        assert_eq!(consumer::dereference_pointer(&a, 1, ptr), 0);
        assert_eq!(consumer::dereference_pointer(&a, 1, ptr), 0);
        assert_eq!(consumer::dereference_pointer(&b, 1, foreign), 0);
        close(&mut files, caller, first);
        assert_eq!(reference(&a, first, 1), (STATUS_INVALID_HANDLE, 0, 0, 0));
        close(&mut files, caller, alias);
        // The last PM alias has never requested a pointer. Both projections remain live.
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(domain, file)
                .unwrap(),
            Some(ptr)
        );
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(other, file)
                .unwrap(),
            Some(foreign)
        );
        assert_eq!(reference(&a, late, 2), (0, ptr, 2, 0));
        let identity = io_manager_mut()
            .hosted_file_identity_at(domain, file, ptr)
            .unwrap()
            .unwrap();
        let mut lease = io_manager_mut()
            .lease_hosted_file_identity(identity)
            .unwrap();
        close(&mut files, caller, late);
        assert_eq!(reference(&a, late, 2), (STATUS_INVALID_HANDLE, 0, 0, 0));
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(other, file)
                .unwrap(),
            None
        );
        assert_eq!(consumer::reference_pointer(&a, 1, ptr), (0, ptr));
        assert_eq!(consumer::dereference_pointer(&a, 1, ptr), 0);
        assert_eq!(consumer::dereference_pointer(&a, 1, ptr), 0);
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(domain, file)
                .unwrap(),
            Some(ptr)
        );
        io_manager_mut()
            .release_hosted_file_publication(&mut lease)
            .unwrap();
        consumer::redrive();
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(domain, file)
                .unwrap(),
            None
        );
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(domain, sibling)
                .unwrap(),
            Some(second)
        );
        close(&mut files, caller, distinct);
        assert_eq!(consumer::dereference_pointer(&a, 1, second), 0);
        assert!(POOL.with_borrow(|p| p.is_empty()));

        // A nested close cancels a building row. Maintenance must leave the
        // allocation owned by the builder until it can roll back safely.
        let mut nested = nt_io_completion::FileCompletionTable::<2>::new();
        nested
            .insert_file(cancelled.raw(), device.raw(), false)
            .unwrap();
        let handle = publish(caller, cancelled, device, 1, 0);
        DURING_ALLOC.with(|hook| {
            hook.set(Some(Box::new(move || {
                close(&mut nested, caller, handle);
                consumer::redrive();
            })))
        });
        assert_eq!(reference(&a, handle, 1), (STATUS_INVALID_HANDLE, 0, 0, 0));
        assert_eq!(
            io_manager_mut()
                .owned_hosted_file_address(domain, cancelled)
                .unwrap(),
            None
        );
        assert!(POOL.with_borrow(|p| p.is_empty()));
    }
    IO.with(|cell| cell.set(std::ptr::null_mut()));
}
