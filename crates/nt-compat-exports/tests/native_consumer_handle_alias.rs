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
use consumer as hosted_consumer_file_objects;
#[allow(clippy::undocumented_unsafe_blocks)]
#[path = "../../../components/ntos-executive/src/hosted_own_file_references.rs"]
mod hosted_own_file_references;
#[allow(clippy::undocumented_unsafe_blocks)]
#[path = "../../../components/ntos-executive/src/hosted_file_pointer_open.rs"]
mod pointer_open;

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
    static FILES: Cell<*mut nt_io_completion::FileCompletionTable> =
        const { Cell::new(std::ptr::null_mut()) };
    static USER_ACCESS: Cell<Result<u32, i32>> = const { Cell::new(Err(0)) };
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
mod provider_file_handles {
    use super::*;
    pub(super) fn with_file_completion<R>(
        operation: impl FnOnce(&mut nt_io_completion::FileCompletionTable) -> R,
    ) -> R {
        // SAFETY: the test lends its table for the length of one adapter call.
        operation(unsafe { FILES.with(Cell::get).as_mut().unwrap() })
    }
    pub(super) fn release_handle_reference(file: u64) {
        with_file_completion(|files| files.release_handle(file).map(|_| ()).unwrap());
    }
}
mod hosted_file_user_access {
    pub(super) fn authorize(
        _: super::NativeHandleCaller,
        _: u64,
        desired_access: u32,
    ) -> Result<u32, i32> {
        assert_eq!(desired_access, 0x0200_0000);
        super::USER_ACCESS.with(std::cell::Cell::get)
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
        describe: impl FnOnce() -> Result<(Vec<u16>, WdmDeviceObjectInit), i32>,
    ) -> Result<DeviceOwner, i32> {
        describe()?;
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
    files: &mut nt_io_completion::FileCompletionTable,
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

/// A driver holding only a pointer opens handles through it, as AFD does for a bound socket.
unsafe fn open_by_pointer(caller: NativeHandleCaller, file: FileId, device: DeviceId) {
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
    const KERNEL_AND_INHERIT: u32 = 0x202;
    let mut files = nt_io_completion::FileCompletionTable::new();
    files.insert_file(file.raw(), device.raw(), false).unwrap();
    let base = publish(caller, file, device, 3, 0);
    let (holder, stranger) = (PumpChannel(0, caller), PumpChannel(1, caller));
    let (status, pointer, _, _) = consumer::reference_handle(&holder, 1, base, 3, 1);
    assert_eq!(status, 0);
    let open = |files: &mut nt_io_completion::FileCompletionTable, channel: &PumpChannel, mode| {
        FILES.with(|cell| cell.set(files));
        let request = pointer_open::Request {
            desired_access: MAXIMUM_ALLOWED,
            attributes: KERNEL_AND_INHERIT,
            mode,
        };
        pointer_open::open(channel, 1, pointer, request)
    };
    let information = |handle| {
        PM.with_borrow(|pm| {
            let target = pm.inspect_native_close_target(caller, handle).unwrap();
            assert_eq!(
                target.object(),
                nt_process::HandleObject::RoutedFile {
                    file_id: file.raw(),
                    device_id: device.raw()
                }
            );
            let information = target.information();
            (information.granted_access.unwrap(), information.attributes)
        })
    };

    // Another driver's pointer value opens nothing.
    assert_eq!(
        open(&mut files, &stranger, AccessMode::KernelMode),
        Err(STATUS_INVALID_PARAMETER)
    );
    // The caller's own access decides for user mode, and it never gets a kernel handle.
    USER_ACCESS.with(|access| access.set(Err(STATUS_ACCESS_DENIED)));
    assert_eq!(
        open(&mut files, &holder, AccessMode::UserMode),
        Err(STATUS_ACCESS_DENIED)
    );
    USER_ACCESS.with(|access| access.set(Ok(0x0012_0089)));
    let user = open(&mut files, &holder, AccessMode::UserMode).unwrap();
    assert_eq!(user & nt_process::native_handle::KERNEL_HANDLE_TAG, 0);
    assert_eq!(information(user), (0x0012_0089, 2));
    let kernel = open(&mut files, &holder, AccessMode::KernelMode).unwrap();
    assert_ne!(kernel & nt_process::native_handle::KERNEL_HANDLE_TAG, 0);
    assert_eq!(information(kernel).0, 0x001f_01ff);

    // Each handle keeps the file open by itself; the refused opens left nothing behind.
    let alive = |io: &mut Io| {
        io.hosted_file_identity_at_address(DRIVERS.with_borrow(|d| d[0].domain), pointer)
    };
    close(&mut files, caller, base);
    close(&mut files, caller, kernel);
    assert_eq!(consumer::dereference_pointer(&holder, 1, pointer), 0);
    assert!(alive(io_manager_mut()).unwrap().is_some());
    close(&mut files, caller, user);
    assert!(alive(io_manager_mut()).unwrap().is_none());
    assert!(POOL.with_borrow(|p| p.is_empty()));
}

/// The driver whose device was opened refers to its own FILE_OBJECT. Each reference is one on the
/// File, which is what keeps IRP_MJ_CLOSE back.
unsafe fn owner_references(caller: NativeHandleCaller, file: FileId, device: DeviceId) {
    const OWN: u64 = 0xf000;
    let (owner, stranger) = (PumpChannel(0, caller), PumpChannel(1, caller));
    let domain = DRIVERS.with_borrow(|drivers| drivers[0].domain);
    io_manager_mut().bind_hosted_file_identity(domain, OWN, file).unwrap();
    let count = || io_manager_mut().file_reference_count(file);
    let before = count();

    assert_eq!(consumer::reference_pointer(&owner, 1, OWN), (0, OWN));
    let handle = publish(caller, file, device, 3, 0);
    assert_eq!(consumer::reference_handle(&owner, 1, handle, 1, 1), (0, OWN, 3, 0));
    assert_eq!(count(), before + 2);
    assert_eq!(
        consumer::reference_pointer(&stranger, 1, OWN),
        (STATUS_INVALID_PARAMETER, 0)
    );
    assert_eq!(consumer::dereference_pointer(&stranger, 1, OWN), STATUS_INVALID_PARAMETER);

    assert_eq!(consumer::dereference_pointer(&owner, 1, OWN), 0);
    assert_eq!(consumer::dereference_pointer_deferred(domain, OWN), 0);
    assert_eq!(count(), before);
    assert_eq!(consumer::dereference_pointer(&owner, 1, OWN), STATUS_INVALID_PARAMETER);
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
    let reopened = open();
    let owned = open();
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
    let mut files = nt_io_completion::FileCompletionTable::new();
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

        open_by_pointer(caller, reopened, device);
        owner_references(caller, owned, device);

        // A nested close cancels a building row. Maintenance must leave the
        // allocation owned by the builder until it can roll back safely.
        let mut nested = nt_io_completion::FileCompletionTable::new();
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
