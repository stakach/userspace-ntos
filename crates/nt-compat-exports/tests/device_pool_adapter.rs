//! Executes the native adapter unchanged with host pool-memory/locking effects.
//! This is not native execution or a replacement implementation of pool retirement.
use core::ptr::{read_unaligned as raw_read_unaligned, read_volatile, write_volatile, write_unaligned};
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use nt_io_manager::{
    DeviceCharacteristics, DeviceFlags, DeviceType, HostedDomainIdentity, IoManager,
    MockDriverBackend, MockObjectPort, WDM_X64_DEVICE_OBJECT_SIZE, WDM_X64_DRIVER_OBJECT_SIZE,
    WDM_X64_FILE_OBJECT_SIZE,
    WDM_X64_IO_TYPE_DEVICE, WDM_X64_IO_TYPE_DRIVER,
};
use nt_types::NtPath;

type ExecutiveIoManager = IoManager<MockObjectPort>;

const FSD_POOL_VADDR: u64 = 0x400000;
const FSD_POOL_FRAMES: u64 = 2;
const POOL_DATA_OFF: u64 = 0x1000;
const PAYLOAD: u64 = POOL_DATA_OFF + 16;
/// Allocations a fixture pool has made; more than any generation a fixture uses.
const MADE: u64 = 1000;
const ADDRESS: u64 = FSD_POOL_VADDR + PAYLOAD;
const CAPACITY: u64 = 0x200;
const HOSTED_DMA_ADAPTER_SIZE: u64 = 0x40;
const HOSTED_DMA_ADAPTER_SIGNATURE_OFFSET: u64 = 0x10;
const HOSTED_SG_CONTEXT_SIZE: u64 = 0x30;
const HOSTED_SG_LIST_SIZE_ONE: u64 = 0x28;
const HOSTED_KINTERRUPT_SIZE: u64 = 0x70;
const POOL_FREE_LIST_MAX: u64 = FSD_POOL_FRAMES * 0x1000 / 16;
static TEST_LOCK: Mutex<()> = Mutex::new(());

unsafe fn hosted_pool_used(pool_view_base: u64) -> u64 {
    (&*(pool_view_base as *const AtomicU64)).load(Ordering::Acquire)
}

// The production allocator reports this through the executive's bounded serial trace.
// This host fixture supplies the same boundary while exercising the native graph logic.
unsafe fn trace_hosted_dma_private_pool_failure(_: DriverInstance, _: u64) {}

#[derive(Clone, Copy)]
struct DriverInstance {
    used: bool,
    exec_pool_va: u64,
    pool_frame_base: u64,
    pml4: u64,
    domain: HostedDomainIdentity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedDeviceBinding(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HostedInterruptGrantIdentity(u64);

fn instance_domain_identity(inst: DriverInstance) -> Option<HostedDomainIdentity> {
    Some(inst.domain)
}

mod allocator {
    pub struct Durable;
    pub fn enter_durable() -> Durable { Durable }
}

// The included retirement adapter calls the production process-manager boundary.
// This pool-only fixture has no process manager or ETHREAD projections to clear.
mod service_sec_image {
    pub fn with_provider_process_manager<R>(f: impl FnOnce(&mut ()) -> R) -> R {
        f(&mut ())
    }
}

mod ps_object_backing {
    pub fn clear_device_to_verify_for_registration(
        _: &mut (),
        _: nt_io_manager::HostedDevicePointerRegistration,
    ) -> Result<(), ()> {
        Ok(())
    }
}

thread_local! {
    static POOL_LOCK: Cell<Option<u64>> = const { Cell::new(None) };
    static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    static MANAGER: Cell<*mut IoManager<MockObjectPort>> = const { Cell::new(core::ptr::null_mut()) };
    static REFUSE_PUBLICATION: Cell<bool> = const { Cell::new(false) };
    static ACCEPTED: Cell<Option<nt_io_manager::HostedDevicePointerRegistration>> = const { Cell::new(None) };
    static PUBLICATION_PIN: RefCell<Option<nt_io_manager::HostedDeviceProjectionReference>> = const { RefCell::new(None) };
    static REFUSE_FILE_FREE: Cell<bool> = const { Cell::new(false) };
    static REFUSE_DEVICE_FREE: Cell<bool> = const { Cell::new(false) };
    static REFUSE_DMA_FREE: Cell<Option<u64>> = const { Cell::new(None) };
    static GUARDED_READ: Cell<Option<(usize, usize)>> = const { Cell::new(None) };
    static ALLOC_FAIL_CALL: Cell<u64> = const { Cell::new(0) };
    static ALLOC_CALLS: Cell<u64> = const { Cell::new(0) };
    static DMA_ALIAS_NEXT_FRAME: Cell<u64> = const { Cell::new(0x9000) };
    static DMA_ALIAS_RECYCLED_FRAME: Cell<Option<u64>> = const { Cell::new(None) };
    static DMA_ALIAS_GENERATION: Cell<u64> = const { Cell::new(0) };
    static DMA_ALIAS_RELEASES: Cell<u64> = const { Cell::new(0) };
    static DMA_ALIAS_RELEASE_FAIL_ONCE: Cell<bool> = const { Cell::new(false) };
    static DMA_ALIAS_PT_FAIL_ONCE: Cell<bool> = const { Cell::new(false) };
    static DMA_ALIAS_ACQUIRE_FAIL_ONCE: Cell<bool> = const { Cell::new(false) };
    static DMA_ALIAS_MAP_FAIL_ONCE: Cell<bool> = const { Cell::new(false) };
}

mod driver_launch {
    use super::*;
    use super::native::dma_owned_sg_alias::NativePage;

    pub unsafe fn acquire_dma_alias_page(inst: DriverInstance, domain: HostedDomainIdentity,
        component_va: u64) -> Result<NativePage, nt_status::NtStatus> {
        if DMA_ALIAS_ACQUIRE_FAIL_ONCE.with(|fail| fail.replace(false)) {
            return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        }
        let frame = DMA_ALIAS_RECYCLED_FRAME.with(|free| free.take()).unwrap_or_else(|| {
            DMA_ALIAS_NEXT_FRAME.with(|next| {
                let frame = next.get(); next.set(frame + 1); frame
            })
        });
        let generation = DMA_ALIAS_GENERATION.with(|next| {
            let generation = next.get() + 1; next.set(generation); generation
        });
        Ok(NativePage { component_va, pml4: inst.pml4, domain, owner: 1,
            frame, generation, map_cap: 0, mapped: false, recycled: false,
            uncertain: false, pt_pending: false, leases: [0; 16] })
    }

    pub unsafe fn map_dma_alias_page(page: &mut NativePage)
        -> Result<(), nt_status::NtStatus> {
        page.map_cap = page.frame + 0x10000;
        if DMA_ALIAS_MAP_FAIL_ONCE.with(|fail| fail.replace(false)) {
            page.uncertain = true;
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        page.mapped = true;
        Ok(())
    }

    pub unsafe fn release_dma_alias_page(page: &mut NativePage)
        -> Result<(), nt_status::NtStatus> {
        if page.frame == 0 || page.uncertain || page.recycled {
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        // Mirror the native ordering: the component leaf is gone before a frame-pool
        // publication can refuse. The exact frame must survive that refusal for Put retry.
        page.map_cap = 0;
        page.mapped = false;
        if DMA_ALIAS_RELEASE_FAIL_ONCE.with(|fail| fail.replace(false)) {
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        }
        DMA_ALIAS_RECYCLED_FRAME.with(|free| {
            assert!(free.get().is_none(), "a frame was recycled twice without acquisition");
            free.set(Some(page.frame));
        });
        DMA_ALIAS_RELEASES.with(|count| count.set(count.get() + 1));
        page.frame = 0;
        page.recycled = true;
        Ok(())
    }

    pub unsafe fn copy_dma_alias_list(_: &NativePage, _: u64, _: u64, _: u64)
        -> Result<(), nt_status::NtStatus> {
        Err(nt_status::NtStatus::INVALID_HANDLE)
    }

    pub unsafe fn retire_dma_alias_pt_if_empty(_: HostedDomainIdentity, _: u64, _: u64)
        -> Result<(), nt_status::NtStatus> {
        if DMA_ALIAS_PT_FAIL_ONCE.with(|fail| fail.replace(false)) {
            Err(nt_status::NtStatus::DEVICE_BUSY)
        } else { Ok(()) }
    }
}

unsafe fn read_unaligned<T>(pointer: *const T) -> T {
    GUARDED_READ.with(|guard| {
        if let Some((base, end)) = guard.get() {
            let address = pointer as usize;
            assert!(address < base || address >= base + WDM_X64_DEVICE_OBJECT_SIZE as usize
                || address.checked_add(core::mem::size_of::<T>()).is_some_and(|last| last <= end),
                "native retirement read past the exact live pool allocation");
        }
    });
    raw_read_unaligned(pointer)
}

fn io_manager_mut() -> &'static mut IoManager<MockObjectPort> {
    // Only synchronous short borrows in this serial fixture; never across a host callback.
    MANAGER.with(|manager| unsafe {
        let pointer = manager.get();
        assert!(!pointer.is_null());
        &mut *pointer
    })
}

struct ManagerScope;
impl Drop for ManagerScope {
    fn drop(&mut self) { MANAGER.with(|manager| manager.set(core::ptr::null_mut())); }
}

mod hosted_device_allocations {
    pub(super) use super::native::{protect_allocation, protects_allocation, stage_device_projection,
        DeviceListOwner,
        registration, accepted_registration, record_accepted_registration, admit_retirement,
        admit_retirement_checked, finish_retirement};

    pub(super) fn publish_registration(
        inst: super::DriverInstance,
        registration: nt_io_manager::HostedDevicePointerRegistration,
    ) -> Result<(), nt_status::NtStatus> {
        // Fixture-only refusal after the actual canonical bind succeeded. Retain a real pin so
        // cleanup cannot mistake copied catalog provenance for canonical retirement permission.
        if super::REFUSE_PUBLICATION.with(|refuse| refuse.get()) {
            super::ACCEPTED.with(|accepted| accepted.set(Some(registration)));
            let pin = super::io_manager_mut()
                .retain_hosted_device_projection_reference(registration).unwrap();
            super::PUBLICATION_PIN.with(|held| *held.borrow_mut() = Some(pin));
            return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        }
        super::native::publish_registration(inst, registration)
    }
}

#[path = "../../../components/ntos-executive/src/hosted_device_publication.rs"]
mod publication;
#[path = "../../../components/ntos-executive/src/hosted_device_retirement.rs"]
mod retirement;

unsafe fn hosted_instance_pool_free_unlocked(inst: DriverInstance, address: u64) -> bool {
    assert_pool_locked(inst.exec_pool_va);
    if REFUSE_DMA_FREE.with(|refuse| refuse.get()) == Some(address) {
        return false;
    }
    if address == ADDRESS && (REFUSE_FILE_FREE.with(|refuse| refuse.get())
        || REFUSE_DEVICE_FREE.with(|refuse| refuse.get())) {
        return false;
    }
    if hosted_instance_pool_allocation_is_free_unlocked(inst, address) != Some(false) {
        return false;
    }
    let Some((exec, _)) = hosted_pool_allocation_exec_range(inst.exec_pool_va, address) else { return false; };
    let head = (inst.exec_pool_va + 8) as *mut u64;
    write_volatile((exec - 8) as *mut u64, read_volatile(head));
    write_volatile(head, address);
    EVENTS.with(|events| events.borrow_mut().push("free"));
    true
}

unsafe fn hosted_instance_pool_alloc_unlocked(inst: DriverInstance, size: u64) -> Option<u64> {
    assert_pool_locked(inst.exec_pool_va);
    let call = ALLOC_CALLS.with(|calls| {
        let call = calls.get() + 1;
        calls.set(call);
        call
    });
    if ALLOC_FAIL_CALL.with(|fail| fail.get()) == call { return None; }
    let used = hosted_pool_used(inst.exec_pool_va);
    let header = (used + 15) & !15;
    let block = header.checked_add(16)?;
    let end = block.checked_add(size)?;
    if end > FSD_POOL_FRAMES * 0x1000 { return None; }
    write_volatile((inst.exec_pool_va + header) as *mut u64, size);
    write_volatile((inst.exec_pool_va + header + 8) as *mut u64, 100 + call);
    write_volatile(inst.exec_pool_va as *mut u64, end);
    Some(FSD_POOL_VADDR + block)
}

fn yield_now() {
    panic!("unexpected native catalog contention/reentry in serial fixture");
}

struct ExecutivePoolLockGuard(u64);
impl Drop for ExecutivePoolLockGuard {
    fn drop(&mut self) {
        POOL_LOCK.with(|lock| {
            assert_eq!(lock.replace(None), Some(self.0));
        });
        EVENTS.with(|events| events.borrow_mut().push("unlock"));
    }
}
thread_local! {
    /// A driver thread is stopped while it holds the pool lock, so root cannot have it.
    static STOPPED_HOLDER: Cell<bool> = const { Cell::new(false) };
}
fn hosted_instance_pool_lock(exec: u64) -> Option<ExecutivePoolLockGuard> {
    if STOPPED_HOLDER.with(Cell::get) { return None; }
    POOL_LOCK.with(|lock| {
        assert_eq!(lock.get(), None, "pool lock acquired recursively");
        lock.set(Some(exec));
    });
    EVENTS.with(|events| events.borrow_mut().push("lock"));
    Some(ExecutivePoolLockGuard(exec))
}
fn assert_pool_locked(exec: u64) {
    POOL_LOCK.with(|lock| assert_eq!(lock.get(), Some(exec)));
}

unsafe fn hosted_instance_pool_allocation_is_free_unlocked(
    inst: DriverInstance, address: u64,
) -> Option<bool> {
    assert_pool_locked(inst.exec_pool_va);
    let mut next = read_volatile((inst.exec_pool_va + 8) as *const u64);
    for _ in 0..16 {
        if next == 0 { return Some(false); }
        if next == address { return Some(true); }
        let offset = next.checked_sub(FSD_POOL_VADDR)?;
        if offset < PAYLOAD || offset >= FSD_POOL_FRAMES * 0x1000 { return None; }
        next = read_volatile((inst.exec_pool_va + offset - 8) as *const u64);
    }
    None
}

unsafe fn hosted_instance_pool_allocation_is_retired_unlocked(
    inst: DriverInstance, address: u64, generation: u64,
) -> bool {
    let free = hosted_instance_pool_allocation_is_free_unlocked(inst, address);
    let header = (inst.exec_pool_va + (address - FSD_POOL_VADDR) - 8) as *const u64;
    (1..=MADE).contains(&generation)
        && (free == Some(true) || free == Some(false) && read_volatile(header) != generation)
}

unsafe fn hosted_pool_allocation_exec_range(exec: u64, address: u64) -> Option<(u64, u64)> {
    assert_pool_locked(exec);
    let found = nt_io_manager::hosted_pool_range::walk_hosted_pool_allocation(
        FSD_POOL_FRAMES * 0x1000,
        read_volatile(exec as *const u64), POOL_DATA_OFF,
        address.checked_sub(FSD_POOL_VADDR)?, 1,
        |header| Some(read_volatile((exec + header) as *const u64)),
    )?;
    (found.base == address - FSD_POOL_VADDR).then_some((exec + found.base, found.capacity))
}

fn trace_pool_free_refusal(_address: u64, _in_use_by: &[u8]) {}

#[path = "../../../components/ntos-executive/src/hosted_device_allocations.rs"]
mod native;

struct Pool {
    _bytes: Box<[u64]>,
    inst: DriverInstance,
}
impl Pool {
    fn new(domain: HostedDomainIdentity, generation: u64, physical: u64) -> Self {
        let mut bytes = vec![0u64; (FSD_POOL_FRAMES * 0x1000 / 8) as usize].into_boxed_slice();
        bytes[0] = PAYLOAD + CAPACITY;
        bytes[(POOL_DATA_OFF / 8) as usize] = CAPACITY;
        bytes[(POOL_DATA_OFF / 8 + 1) as usize] = generation;
        bytes[(nt_io_manager::hosted_pool_arena::GENERATION_OFFSET / 8) as usize] = MADE;
        let inst = DriverInstance {
            used: true,
            exec_pool_va: bytes.as_mut_ptr() as u64,
            pool_frame_base: physical, pml4: physical + 1, domain,
        };
        Self { _bytes: bytes, inst }
    }
    unsafe fn set_generation(&self, generation: u64) {
        let _lock = hosted_instance_pool_lock(self.inst.exec_pool_va).unwrap();
        write_volatile((self.inst.exec_pool_va + PAYLOAD - 8) as *mut u64, generation);
    }
    unsafe fn free_storage(&self) -> bool {
        let _lock = hosted_instance_pool_lock(self.inst.exec_pool_va).unwrap();
        hosted_instance_pool_free_unlocked(self.inst, ADDRESS)
    }
    /// Mock the native allocator's exact free-list effect, not its authority policy.
    unsafe fn free_locked(&self, acknowledged: bool) -> bool {
        assert_pool_locked(self.inst.exec_pool_va);
        if !acknowledged { return false; }
        let head = (self.inst.exec_pool_va + 8) as *mut u64;
        write_volatile((self.inst.exec_pool_va + PAYLOAD - 8) as *mut u64, read_volatile(head));
        write_volatile(head, ADDRESS);
        EVENTS.with(|events| events.borrow_mut().push("free"));
        true
    }
}

unsafe fn populate_device_driver_list(pool: &Pool) -> u64 {
    let exec = pool.inst.exec_pool_va;
    let driver_address = ADDRESS + CAPACITY + 16;
    let driver_exec = exec + PAYLOAD + CAPACITY + 16;
    write_volatile(exec as *mut u64, PAYLOAD + CAPACITY + 16 + 0x200);
    write_volatile((driver_exec - 16) as *mut u64, 0x200);
    write_volatile((driver_exec - 8) as *mut u64, 1);
    write_unaligned(driver_exec as *mut i16, WDM_X64_IO_TYPE_DRIVER);
    write_unaligned((driver_exec + 8) as *mut u64, ADDRESS);
    let device_exec = exec + PAYLOAD;
    write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    write_unaligned((device_exec + 8) as *mut u64, driver_address);
    write_unaligned((device_exec + 0x48) as *mut u32, DeviceType::UNKNOWN.0);
    driver_address
}

#[test]
fn dma_pair_retains_exact_members_across_mutation_refusal_and_retry() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 89, 0xd000);
    unsafe {
        let device_exec = pool.inst.exec_pool_va + PAYLOAD;
        write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
        write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
        native::protect_allocation(pool.inst, ADDRESS).unwrap();

        // The second allocation refuses before publication. Its first member and empty
        // lease row must be fully released, so a fresh lease may be provisioned.
        ALLOC_CALLS.with(|calls| calls.set(0));
        ALLOC_FAIL_CALL.with(|fail| fail.set(2));
        assert_eq!(native::provision_dma_adapter_pair(pool.inst, 991),
            Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES));
        ALLOC_FAIL_CALL.with(|fail| fail.set(0));
        assert!(!native::has_dma_adapter_pair(991));

        let (adapter, ops) = native::provision_dma_adapter_pair(pool.inst, 992).unwrap();
        assert_ne!(adapter, ops);
        assert!(native::generic_free_admission(pool.inst, adapter).is_err());
        assert!(native::generic_free_admission(pool.inst, ops).is_err());
        // The provider-writable field names an unrelated protected Device. Retirement
        // must use the two row-captured physical identities, never this field.
        let adapter_exec = pool.inst.exec_pool_va + adapter - FSD_POOL_VADDR;
        write_unaligned((adapter_exec + 8) as *mut u64, ADDRESS);
        let device_before = read_unaligned(device_exec as *const i16);
        let ops_exec = pool.inst.exec_pool_va + ops - FSD_POOL_VADDR;
        let original_generation = read_volatile((ops_exec - 8) as *const u64);
        write_volatile((ops_exec - 8) as *mut u64, original_generation + 1);
        let mut puts = 0;
        assert_eq!(native::retire_dma_adapter_pair(pool.inst, 992, adapter, || {
            puts += 1;
            Ok(())
        }), Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(puts, 0, "stale physical generation cannot put the lease");
        write_volatile((ops_exec - 8) as *mut u64, original_generation);
        assert_eq!(native::retire_dma_adapter_pair(pool.inst, 992, adapter, || {
            puts += 1;
            Err(nt_status::NtStatus::DEVICE_BUSY)
        }), Err(nt_status::NtStatus::DEVICE_BUSY));
        assert_eq!(puts, 1);
        assert!(native::generic_free_admission(pool.inst, ops).is_err());
        REFUSE_DMA_FREE.with(|refuse| refuse.set(Some(ops)));
        assert_eq!(native::retire_dma_adapter_pair(pool.inst, 992, adapter, || {
            puts += 1;
            Ok(())
        }), Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(puts, 2, "the refused logical put has no effect and can retry");
        assert!(native::has_dma_adapter_pair(992));
        REFUSE_DMA_FREE.with(|refuse| refuse.set(None));
        native::retire_dma_adapter_pair(pool.inst, 992, adapter, || {
            puts += 1;
            Ok(())
        }).unwrap();
        assert_eq!(puts, 2, "physical retry must not replay acknowledged logical put");
        assert!(!native::has_dma_adapter_pair(992));
        assert!(native::protects_allocation(pool.inst, adapter));
        assert!(native::generic_free_admission(pool.inst, adapter).is_err());
        assert!(!native::instance_quiesced(pool.inst));
        let (next_adapter, _) = native::provision_dma_adapter_pair(pool.inst, 993).unwrap();
        assert_ne!(next_adapter, adapter, "retired raw adapter address must not be reused");
        assert_eq!(native::retire_dma_adapter_pair(pool.inst, 992, adapter, || Ok(())),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        native::retire_dma_adapter_pair(pool.inst, 993, next_adapter, || Ok(())).unwrap();
        assert_eq!(read_unaligned(device_exec as *const i16), device_before);
        assert!(native::protects_allocation(pool.inst, ADDRESS));
        retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
            retirement::CanonicalRetirement::ConfirmedUnbound { domain }, None).unwrap();
        REFUSE_DMA_FREE.with(|refuse| refuse.set(Some(adapter)));
        assert_eq!(native::drain_dma_adapter_tombstones(pool.inst),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert!(!native::instance_quiesced(pool.inst));
        REFUSE_DMA_FREE.with(|refuse| refuse.set(None));
        native::drain_dma_adapter_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
    }
}

#[test]
fn dma_private_graph_retires_captured_members_and_mapping_once() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 90, 0xe000);
    unsafe {
        let (map, context, list) = native::provision_dma_private_graph(
            pool.inst, 777, 1, native::DmaPrivateKind::ScatterGatherBorrowed, ADDRESS,
        ).unwrap();
        assert_ne!(map, context);
        assert_ne!(context, list);
        native::record_dma_private_mapping(pool.inst, 777, map, 0x1000, 0x2000, 64,
            || Ok(501)).unwrap();
        native::record_dma_private_mapping(pool.inst, 777, map, 0x2000, 0x3000, 64,
            || Ok(502)).unwrap();
        let map_exec = pool.inst.exec_pool_va + map - FSD_POOL_VADDR;
        let context_exec = pool.inst.exec_pool_va + context - FSD_POOL_VADDR;
        let list_exec = pool.inst.exec_pool_va + list - FSD_POOL_VADDR;
        // Both driver-visible links are mutable and name another allocation.
        write_unaligned((context_exec + 8) as *mut u64, ADDRESS);
        write_unaligned((list_exec + 8) as *mut u64, ADDRESS);
        assert!(native::generic_free_admission(pool.inst, map).is_err());
        assert!(native::generic_free_admission(pool.inst, context).is_err());
        let original_generation = read_volatile((map_exec - 8) as *const u64);
        write_volatile((map_exec - 8) as *mut u64, original_generation + 1);
        let mut releases = Vec::new();
        assert_eq!(native::retire_dma_private_graph(pool.inst, 777, list, true, |_| {
            releases.push(0);
            Ok(())
        }), Err(nt_status::NtStatus::INVALID_HANDLE));
        assert!(releases.is_empty());
        write_volatile((map_exec - 8) as *mut u64, original_generation);
        assert_eq!(native::retire_dma_private_graph(pool.inst, 777, list, true, |id| {
            releases.push(id);
            if id == 502 { Err(nt_status::NtStatus::DEVICE_BUSY) } else { Ok(()) }
        }), Err(nt_status::NtStatus::DEVICE_BUSY));
        assert_eq!(releases, vec![501, 502]);
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, context), Some(false),
                "an unretired mapping keeps its SG context live for the exact retry");
        }
        native::retire_dma_private_graph(pool.inst, 777, list, true, |id| {
            releases.push(id);
            Ok(())
        }).unwrap();
        assert_eq!(releases, vec![501, 502, 502], "retry cannot replay acknowledged release");
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, context), Some(true),
                "an exact retired SG context is not a pointer-only release identity");
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, ADDRESS), Some(false));
        }
        assert!(native::generic_free_admission(pool.inst, map).is_err());
        assert!(!native::instance_quiesced(pool.inst));
        REFUSE_DMA_FREE.with(|refuse| refuse.set(Some(map)));
        assert_eq!(native::drain_dma_private_tombstones(pool.inst),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert!(!native::instance_quiesced(pool.inst));
        REFUSE_DMA_FREE.with(|refuse| refuse.set(None));
        native::drain_dma_private_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
    }
}

#[test]
fn retired_owned_sg_lists_keep_unique_addresses_without_consuming_the_driver_pool() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 110, 0xf000);
    let used_before = unsafe { hosted_pool_used(pool.inst.exec_pool_va) };
    let frame_releases_before = DMA_ALIAS_RELEASES.with(Cell::get);
    let fresh_frames_before = DMA_ALIAS_NEXT_FRAME.with(Cell::get);
    let mut lists = Vec::new();
    unsafe {
        for request in 1..=64 {
            let (_, _, list) = native::provision_dma_private_graph(
                pool.inst, 997, request, native::DmaPrivateKind::ScatterGatherOwned, 0,
            ).unwrap_or_else(|status| panic!(
                "SG graph request {request} failed with {status:?}",
            ));
            assert!(!lists.contains(&list), "retired pointer-only list VA was reused");
            native::retire_dma_private_graph(pool.inst, 997, list, true, |_| Ok(())).unwrap();
            lists.push(list);
            assert_eq!(hosted_pool_used(pool.inst.exec_pool_va), used_before,
                "request {request} retained a completed graph in the driver pool");
        }
        assert!(native::instance_ready_to_drain_dma_tombstones(pool.inst),
            "retired owned SG aliases must not block their own teardown drain");
        native::drain_dma_private_tombstones(pool.inst).unwrap();
    }
    assert_eq!(DMA_ALIAS_RELEASES.with(Cell::get), frame_releases_before + 4);
    assert_eq!(DMA_ALIAS_NEXT_FRAME.with(Cell::get), fresh_frames_before + 1,
        "later alias pages should recycle the first exact retired frame");
}

#[test]
fn retired_owned_sg_alias_allows_its_own_teardown_drain() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 112, 0xf200);
    unsafe {
        let (_, _, list) = native::provision_dma_private_graph(
            pool.inst, 999, 1, native::DmaPrivateKind::ScatterGatherOwned, 0,
        ).unwrap();
        assert!(!native::instance_ready_to_drain_dma_tombstones(pool.inst));
        native::retire_dma_private_graph(pool.inst, 999, list, true, |_| Ok(())).unwrap();
        assert!(native::instance_ready_to_drain_dma_tombstones(pool.inst),
            "a retired alias arena must not block its own teardown drain");
        native::drain_dma_private_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
    }
}

#[test]
fn definite_owned_sg_acquisition_refusal_is_drainable_without_a_native_page() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(1901, 1), cookie: 1901,
    };
    let pool = Pool::new(domain, 113, 0xf300);
    DMA_ALIAS_ACQUIRE_FAIL_ONCE.with(|fail| fail.set(true));
    unsafe {
        assert_eq!(native::provision_dma_private_graph(
            pool.inst, 1000, 1, native::DmaPrivateKind::ScatterGatherOwned, 0,
        ), Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES));
        assert!(native::instance_ready_to_drain_dma_tombstones(pool.inst),
            "a definite pre-acquisition refusal owns no native frame or cap");
        native::drain_dma_private_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
    }
}

#[test]
fn uncertain_owned_sg_mapping_blocks_teardown_readiness() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(1902, 1), cookie: 1902,
    };
    let pool = Pool::new(domain, 114, 0xf400);
    DMA_ALIAS_MAP_FAIL_ONCE.with(|fail| fail.set(true));
    unsafe {
        assert_eq!(native::provision_dma_private_graph(
            pool.inst, 1001, 1, native::DmaPrivateKind::ScatterGatherOwned, 0,
        ), Err(nt_status::NtStatus::DEVICE_BUSY));
        assert!(!native::instance_ready_to_drain_dma_tombstones(pool.inst));
        assert!(!native::instance_quiesced(pool.inst));
        assert_eq!(native::drain_dma_private_tombstones(pool.inst),
            Err(nt_status::NtStatus::DEVICE_BUSY));
    }
}

#[test]
fn owned_sg_retry_finishes_retained_frame_and_pt_without_replaying_a_new_graph() {
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 111, 0xf100);
    let before = DMA_ALIAS_RELEASES.with(Cell::get);
    let mut last_list = 0;
    unsafe {
        for request in 1..=16 {
            let (_, _, list) = native::provision_dma_private_graph(
                pool.inst, 998, request, native::DmaPrivateKind::ScatterGatherOwned, 0,
            ).unwrap();
            if request == 16 {
                DMA_ALIAS_RELEASE_FAIL_ONCE.with(|fail| fail.set(true));
                assert_eq!(native::retire_dma_private_graph(
                    pool.inst, 998, list, true, |_| Ok(()),
                ), Err(nt_status::NtStatus::DEVICE_BUSY));
                last_list = list;
            } else {
                native::retire_dma_private_graph(pool.inst, 998, list, true, |_| Ok(())).unwrap();
            }
        }
        assert_eq!(DMA_ALIAS_RELEASES.with(Cell::get), before);
        native::retire_dma_private_graph(pool.inst, 998, last_list, true, |_| Ok(())).unwrap();
        assert_eq!(DMA_ALIAS_RELEASES.with(Cell::get), before + 1);
        DMA_ALIAS_PT_FAIL_ONCE.with(|fail| fail.set(true));
        assert_eq!(native::drain_dma_private_tombstones(pool.inst),
            Err(nt_status::NtStatus::DEVICE_BUSY));
        assert!(!native::instance_quiesced(pool.inst));
        native::drain_dma_private_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
    }
}

#[test]
fn dma_private_mapping_id_has_one_graph_owner() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(903, 1),
        cookie: 903,
    };
    let pool = Pool::new(domain, 91, 0xe100);
    unsafe {
        let (first, _, _) = native::provision_dma_private_graph(
            pool.inst, 778, 1, native::DmaPrivateKind::Map, 0,
        ).unwrap();
        let (second, _, _) = native::provision_dma_private_graph(
            pool.inst, 778, 2, native::DmaPrivateKind::Map, 0,
        ).unwrap();
        assert_ne!(first, second);
        let mut registrations = 0;
        assert_eq!(native::record_dma_private_mapping(
            pool.inst, 778, first, 0x1000, 0x2000, 64,
            || { registrations += 1; Ok(501) },
        ), Ok(501));
        // A lost MAP_TRANSFER reply leaves the canonical mapping live without a shared
        // record. A second token must not acquire the same manager mapping ID.
        assert_eq!(native::record_dma_private_mapping(
            pool.inst, 778, second, 0x1000, 0x2000, 64,
            || { registrations += 1; Ok(501) },
        ), Err(nt_status::NtStatus::OBJECT_NAME_COLLISION));
        assert_eq!(registrations, 1, "cross-graph replay cannot call the manager");
        assert_eq!(native::record_dma_private_mapping(
            pool.inst, 778, first, 0x1000, 0x2000, 64,
            || { registrations += 1; Ok(501) },
        ), Ok(501));
        assert_eq!(registrations, 1, "same graph reuses its authoritative mapping ID");
        let mut releases = Vec::new();
        native::retire_dma_private_graph(pool.inst, 778, first, false,
            |id| { releases.push(id); Ok(()) }).unwrap();
        native::retire_dma_private_graph(pool.inst, 778, second, false,
            |id| { releases.push(id); Ok(()) }).unwrap();
        assert_eq!(releases, vec![501]);
        native::drain_dma_private_tombstones(pool.inst).unwrap();
    }
}

#[test]
fn dma_private_replay_receipt_binds_exact_lease_mapping_and_lifetime() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(905, 1),
        cookie: 905,
    };
    let pool = Pool::new(domain, 93, 0xe300);
    unsafe {
        let (first, _, _) = native::provision_dma_private_graph(
            pool.inst, 781, 1, native::DmaPrivateKind::Map, 0,
        ).unwrap();
        let (second, _, _) = native::provision_dma_private_graph(
            pool.inst, 782, 2, native::DmaPrivateKind::Map, 0,
        ).unwrap();
        native::record_dma_private_mapping(pool.inst, 781, first, 0x1000, 0x2000, 64,
            || Ok(601)).unwrap();
        native::record_dma_private_mapping(pool.inst, 782, second, 0x2000, 0x3000, 64,
            || Ok(602)).unwrap();

        // The shared record tuple alone cannot authorize replay under another device's
        // adapter. The receipt names both the root lease and its saved manager mapping ID.
        assert_eq!(native::dma_private_mapping_receipt(pool.inst, first, 0x1000, 0x2000, 64),
            Some((781, 601)));
        assert_eq!(native::dma_private_mapping_receipt(pool.inst, second, 0x2000, 0x3000, 64),
            Some((782, 602)));
        assert_eq!(native::dma_private_mapping_receipt(pool.inst, first, 0x2000, 0x3000, 64), None);
        assert_eq!(native::dma_private_mapping_receipt(pool.inst, second, 0x1000, 0x2000, 64), None);

        native::retire_dma_private_graph(pool.inst, 781, first, false, |_| Ok(())).unwrap();
        assert_eq!(native::dma_private_mapping_receipt(pool.inst, first, 0x1000, 0x2000, 64), None,
            "a stale shared record cannot recreate a released manager mapping");
        native::retire_dma_private_graph(pool.inst, 782, second, false, |_| Ok(())).unwrap();
        native::drain_dma_private_tombstones(pool.inst).unwrap();
    }
}

#[test]
fn dma_private_retirement_replays_only_exact_tombstone_receipt() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(904, 1),
        cookie: 904,
    };
    let pool = Pool::new(domain, 92, 0xe200);
    unsafe {
        let (map, _, _) = native::provision_dma_private_graph(
            pool.inst, 779, 1, native::DmaPrivateKind::Map, 0,
        ).unwrap();
        let (_, _, list) = native::provision_dma_private_graph(
            pool.inst, 779, 2, native::DmaPrivateKind::ScatterGatherBorrowed, ADDRESS,
        ).unwrap();
        let mut releases = 0;
        native::retire_dma_private_graph(pool.inst, 779, map, false,
            |_| { releases += 1; Ok(()) }).unwrap();
        native::retire_dma_private_graph(pool.inst, 779, list, true,
            |_| { releases += 1; Ok(()) }).unwrap();
        // If the successful reply was lost, repeating the same operation acknowledges the
        // retained exact address. Neither a foreign lease nor the opposite operation may.
        native::retire_dma_private_graph(pool.inst, 779, map, false,
            |_| { releases += 1; Ok(()) }).unwrap();
        native::retire_dma_private_graph(pool.inst, 779, list, true,
            |_| { releases += 1; Ok(()) }).unwrap();
        assert_eq!(releases, 0, "receipt replay cannot release a manager mapping again");
        assert_eq!(native::retire_dma_private_graph(pool.inst, 780, map, false, |_| Ok(())),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(native::retire_dma_private_graph(pool.inst, 779, map, true, |_| Ok(())),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(native::retire_dma_private_graph(pool.inst, 779, list, false, |_| Ok(())),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        native::drain_dma_private_tombstones(pool.inst).unwrap();
    }
}

#[test]
fn interrupt_projection_tombstone_blocks_stale_pointer_aba_and_retries_exact_free() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(902, 1),
        cookie: 902,
    };
    let pool = Pool::new(domain, 43, 0x902000);
    let binding = HostedDeviceBinding(17);
    let grant = HostedInterruptGrantIdentity(29);
    unsafe {
        let (first, generation) = native::provision_interrupt_projection(pool.inst, binding, grant).unwrap();
        assert_ne!(generation, 0);
        assert_eq!(native::prepared_interrupt_projection_owner(pool.inst, first),
            Ok((binding, grant, generation)),
            "CONNECT must recover the exact grant and allocation generation");
        assert_eq!(native::provision_interrupt_projection(pool.inst, binding, grant),
            Err(nt_status::NtStatus::DEVICE_BUSY),
            "a lost PROVISION reply must not replay a pointer that may have escaped");
        assert!(native::generic_free_admission(pool.inst, first).is_err());
        let first_exec = pool.inst.exec_pool_va + first - FSD_POOL_VADDR;
        // A plausible allocation at the same address with another physical generation cannot
        // satisfy the retained projection identity.
        write_volatile((first_exec - 8) as *mut u64, generation + 1);
        assert_eq!(native::validate_interrupt_projection(pool.inst, binding, first),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        write_volatile((first_exec - 8) as *mut u64, generation);
        native::mark_interrupt_projection_effect_started(pool.inst, binding, first).unwrap();
        assert_eq!(native::provision_interrupt_projection(pool.inst, binding, grant),
            Err(nt_status::NtStatus::DEVICE_BUSY),
            "an uncertain canonical effect must not replay PROVISION");
        native::bind_interrupt_projection(pool.inst, binding, first, 77, 3).unwrap();
        assert_eq!(native::cancel_interrupt_projection_after_proven_no_effect(
            pool.inst, binding, first), Err(nt_status::NtStatus::INVALID_HANDLE),
            "an installed connection cannot be canceled as absent");
        assert_eq!(native::interrupt_projection_connection_for_retirement(pool.inst, binding, first),
            Ok(Some((77, 3))));
        assert_eq!(native::cancel_prepared_interrupt_projection(pool.inst, binding, first),
            Err(nt_status::NtStatus::INVALID_HANDLE),
            "canonical publication cannot be canceled as a definite pre-effect refusal");

        // The driver-writable projection can name another pool object. Canonical retirement
        // records only the root's captured identity and never follows that byte.
        write_unaligned(first_exec as *mut u64, ADDRESS);
        native::mark_interrupt_projection_canonical_retired(pool.inst, binding, first, (77, 3)).unwrap();
        assert_eq!(native::interrupt_projection_connection_for_retirement(pool.inst, binding, first),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert!(native::generic_free_admission(pool.inst, first).is_err());

        let (second, _) = native::provision_interrupt_projection(pool.inst, binding, grant).unwrap();
        assert_ne!(second, first, "retired pointer must not ABA into the next connection");
        native::cancel_prepared_interrupt_projection(pool.inst, binding, second).unwrap();
        assert!(native::generic_free_admission(pool.inst, second).is_err());
        let (third, _) = native::provision_interrupt_projection(pool.inst, binding, grant).unwrap();
        assert_ne!(third, second, "definite failed CONNECT must permit a fresh retry");
        native::mark_interrupt_projection_effect_started(pool.inst, binding, third).unwrap();
        native::admit_interrupt_projection_canonical_retirement(
            pool.inst, binding, third, (78, 4),
        ).unwrap();
        native::mark_interrupt_projection_canonical_retired(
            pool.inst, binding, third, (78, 4),
        ).unwrap();
        assert!(native::generic_free_admission(pool.inst, third).is_err());
        let (fourth, _) = native::provision_interrupt_projection(pool.inst, binding, grant).unwrap();
        assert_ne!(fourth, third,
            "an installed canonical route can be reconciled after final bind refusal");
        native::mark_interrupt_projection_effect_started(pool.inst, binding, fourth).unwrap();
        native::cancel_interrupt_projection_after_proven_no_effect(
            pool.inst, binding, fourth,
        ).unwrap();
        let (fifth, _) = native::provision_interrupt_projection(pool.inst, binding, grant).unwrap();
        assert_ne!(fifth, fourth,
            "a definitively absent canonical effect permits a fresh projection");
        native::cancel_prepared_interrupt_projection(pool.inst, binding, fifth).unwrap();

        REFUSE_DMA_FREE.with(|refuse| refuse.set(Some(first)));
        assert_eq!(native::drain_interrupt_projection_tombstones(pool.inst),
            Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED));
        assert!(native::generic_free_admission(pool.inst, first).is_err());
        REFUSE_DMA_FREE.with(|refuse| refuse.set(None));
        native::drain_interrupt_projection_tombstones(pool.inst).unwrap();
        assert!(native::instance_quiesced(pool.inst));
        let _pool_lock = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, first), Some(true));
    }
}

#[test]
fn file_capture_collision_retains_dma_pair_owner_for_both_members() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(902, 1),
        cookie: 902,
    };
    let pool = Pool::new(domain, 23, 0x902000);
    unsafe {
        let (adapter, ops) = native::provision_dma_adapter_pair(pool.inst, 994).unwrap();
        let exec = pool.inst.exec_pool_va;
        write_unaligned((exec + PAYLOAD + 0x60) as *mut u64, ops);
        let name_collision = native::protect_file_storage(pool.inst, 41, ADDRESS).unwrap_err();
        write_unaligned((exec + ops - FSD_POOL_VADDR + 0x60) as *mut u64, ADDRESS);
        let file_collision = native::protect_file_storage(pool.inst, 42, ops).unwrap_err();
        assert!(native::generic_free_admission(pool.inst, adapter).is_err());
        assert!(native::generic_free_admission(pool.inst, ops).is_err());
        native::retire_dma_adapter_pair(pool.inst, 994, adapter, || Ok(())).unwrap();
        native::drain_dma_adapter_tombstones(pool.inst).unwrap();
        assert_eq!(name_collision.status, nt_status::NtStatus::OBJECT_NAME_COLLISION);
        assert_eq!(file_collision.status, nt_status::NtStatus::OBJECT_NAME_COLLISION);
        assert!(!name_collision.no_root_owner, "Name aliases root-owned DMA storage");
        assert!(!file_collision.no_root_owner, "File aliases root-owned DMA storage");
    }
}

#[test]
fn actual_file_broker_frees_constructor_name_after_driver_replaces_field() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(901, 1),
        cookie: 901,
    };
    let pool = Pool::new(domain, 17, 0x901000);
    let name_a = ADDRESS + CAPACITY + 16;
    let name_b = name_a + 0x100 + 16;
    unsafe {
        let exec = pool.inst.exec_pool_va;
        write_volatile((exec + PAYLOAD + CAPACITY) as *mut u64, 0x100);
        write_volatile((exec + PAYLOAD + CAPACITY + 8) as *mut u64, 18);
        write_volatile((exec + PAYLOAD + CAPACITY + 0x110) as *mut u64, 0x100);
        write_volatile((exec + PAYLOAD + CAPACITY + 0x118) as *mut u64, 19);
        write_volatile(exec as *mut u64, PAYLOAD + CAPACITY + 0x220);
        write_unaligned((exec + PAYLOAD + 0x60) as *mut u64, name_a);
        assert_eq!(native::file_storage_bound_generation(pool.inst, 41, ADDRESS), None);
        native::protect_file_storage(pool.inst, 41, ADDRESS).unwrap();
        let collision = native::protect_file_storage(pool.inst, 41, ADDRESS).err().unwrap();
        assert!(!collision.no_root_owner);
        assert!(native::cancel_unpublished_file_capture(pool.inst, 41, ADDRESS));
        drop(native::generic_free_admission(pool.inst, ADDRESS).unwrap());
        native::protect_file_storage(pool.inst, 41, ADDRESS).unwrap();
        assert_eq!(native::file_storage_bound_generation(pool.inst, 41, ADDRESS), None);
        assert_eq!(native::file_storage_bound_generation(pool.inst, 41, ADDRESS), None);
        assert!(!native::mark_file_unbound_exact(pool.inst, 41, ADDRESS, 7));
        assert_eq!(native::retire_file_storage(pool.inst, 41, ADDRESS),
            Err(nt_status::NtStatus::DEVICE_BUSY));
        assert!(native::mark_file_bound(pool.inst, 41, ADDRESS, 7));
        assert_eq!(native::file_storage_bound_generation(pool.inst, 41, ADDRESS), Some(7));
        assert!(!native::mark_file_unbound_exact(pool.inst, 41, ADDRESS, 6));
        assert_eq!(native::retire_file_storage(pool.inst, 41, ADDRESS),
            Err(nt_status::NtStatus::DEVICE_BUSY));
        write_unaligned((exec + PAYLOAD + 0x60) as *mut u64, name_b);
        assert!(native::generic_free_admission(pool.inst, name_a).is_err());
        assert!(native::generic_free_admission(pool.inst, ADDRESS).is_err());
        drop(native::generic_free_admission(pool.inst, name_b).unwrap());
        assert!(native::mark_file_unbound_exact(pool.inst, 41, ADDRESS, 7));
        REFUSE_FILE_FREE.with(|refuse| refuse.set(true));
        assert_eq!(native::retire_file_storage(pool.inst, 41, ADDRESS),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(native::file_storage_retirement_disposition(pool.inst, 41, ADDRESS, 17), Ok(1));
        assert_eq!(native::file_storage_retirement_disposition(pool.inst, 41, ADDRESS, 18),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        REFUSE_FILE_FREE.with(|refuse| refuse.set(false));
        drop(native::generic_free_admission(pool.inst, name_a).unwrap());
        assert!(native::generic_free_admission(pool.inst, ADDRESS).is_err());
        native::retire_file_storage(pool.inst, 41, ADDRESS).unwrap();
        assert_eq!(native::file_storage_retirement_disposition(pool.inst, 41, ADDRESS, 17), Ok(3));
        assert_eq!(native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, 18),
            Err(nt_status::NtStatus::INVALID_HANDLE));
        assert_eq!(native::acknowledge_file_storage_retirement(pool.inst, 42, ADDRESS, 17),
            Err(nt_status::NtStatus::INVALID_HANDLE), "another File's storage");
        native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, 17).unwrap();
        // The component may not have seen the reply, and asks again.
        native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, 17).unwrap();
        assert_eq!(native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, MADE + 1),
            Err(nt_status::NtStatus::INVALID_HANDLE), "storage that never existed");
        STOPPED_HOLDER.with(|stopped| stopped.set(true));
        assert_eq!(native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, 17),
            Err(nt_status::NtStatus::DEVICE_BUSY));
        STOPPED_HOLDER.with(|stopped| stopped.set(false));
        {
            // The address now has the storage of another File.
            let _lock = hosted_instance_pool_lock(exec).unwrap();
            let head = (exec + 8) as *mut u64;
            assert_eq!(read_volatile(head), ADDRESS);
            write_volatile(head, name_a);
            write_volatile((exec + PAYLOAD - 8) as *mut u64, 20);
        }
        native::protect_file_storage(pool.inst, 43, ADDRESS).unwrap();
        native::acknowledge_file_storage_retirement(pool.inst, 41, ADDRESS, 17).unwrap();
        assert_eq!(native::acknowledge_file_storage_retirement(pool.inst, 43, ADDRESS, 20),
            Err(nt_status::NtStatus::INVALID_HANDLE), "still in use");
        assert!(native::cancel_unpublished_file_capture(pool.inst, 43, ADDRESS));
        assert!(pool.free_storage());
        let _lock = hosted_instance_pool_lock(exec).unwrap();
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, name_a), Some(true));
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, ADDRESS), Some(true));
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, name_b), Some(false));
    }
    let refused = unsafe { native::protect_file_storage(pool.inst, 41, ADDRESS) }.err().unwrap();
    assert!(refused.no_root_owner);
}

// The source adapter's admitted CREATE tuple is a controlled input here. The
// actual native storage row and pool generation are exercised below; physical
// route/dispatch authentication needs its own root adapter fixture.
#[derive(Clone, Copy)]
struct CreateNameFixtureOwner {
    file_id: u64,
    binding: u64,
    file: u64,
    file_generation: u64,
    name: u64,
    name_generation: u64,
    canonical_irp: u64,
}

unsafe fn populate_create_name_fixture(pool: &Pool, file_id: u64) -> (CreateNameFixtureOwner, u64) {
    let name = ADDRESS + CAPACITY + 16;
    let replacement = name + 0x100 + 16;
    let exec = pool.inst.exec_pool_va;
    write_volatile((exec + PAYLOAD + CAPACITY) as *mut u64, 0x100);
    write_volatile((exec + PAYLOAD + CAPACITY + 8) as *mut u64, 25);
    write_volatile((exec + PAYLOAD + CAPACITY + 0x110) as *mut u64, 0x100);
    write_volatile((exec + PAYLOAD + CAPACITY + 0x118) as *mut u64, 26);
    write_volatile(exec as *mut u64, PAYLOAD + CAPACITY + 0x220);
    write_unaligned((exec + PAYLOAD) as *mut i16, nt_io_manager::WDM_X64_IO_TYPE_FILE);
    write_unaligned((exec + PAYLOAD + 2) as *mut u16, WDM_X64_FILE_OBJECT_SIZE as u16);
    write_unaligned((exec + PAYLOAD + 0x58) as *mut u16, 4);
    write_unaligned((exec + PAYLOAD + 0x5a) as *mut u16, 4);
    write_unaligned((exec + PAYLOAD + 0x60) as *mut u64, name);
    write_unaligned((exec + replacement - FSD_POOL_VADDR) as *mut u16, b'\\' as u16);
    write_unaligned((exec + replacement - FSD_POOL_VADDR + 2) as *mut u16, b'x' as u16);
    native::protect_file_storage(pool.inst, file_id, ADDRESS).unwrap();
    assert!(native::mark_file_bound(pool.inst, file_id, ADDRESS, 3));
    (CreateNameFixtureOwner {
        file_id, binding: 3, file: ADDRESS, file_generation: 24,
        name, name_generation: 25, canonical_irp: 0x30000000002,
    }, replacement)
}

fn create_name_owner(owner: CreateNameFixtureOwner) -> native::CreateNameOwner {
    native::CreateNameOwner {
        file_id: owner.file_id,
        binding_generation: owner.binding,
        file_address: owner.file,
        canonical_irp: owner.canonical_irp,
    }
}

unsafe fn active_create_name_free(
    inst: DriverInstance, owner: CreateNameFixtureOwner, address: u64,
) -> nt_status::NtStatus {
    let proof = create_name_owner(owner);
    let (projection, selected) = match native::source_create_name_free_admission(inst, address, Some(proof)) {
        Ok(admission) => admission,
        Err(status) => return status,
    };
    let Some(_pool) = hosted_instance_pool_lock(inst.exec_pool_va) else {
        return nt_status::NtStatus::DEVICE_BUSY;
    };
    if selected {
        let expected = nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity {
            component_address: address,
            pool_generation: owner.name_generation,
            capacity: 0x100,
        };
        return match native::defer_create_name_free_unlocked(&projection, inst, proof, expected) {
            Ok(()) => nt_status::NtStatus::PENDING,
            Err(status) => status,
        };
    }
    if hosted_instance_pool_free_unlocked(inst, address) { nt_status::NtStatus::SUCCESS }
    else { nt_status::NtStatus::INVALID_HANDLE }
}

unsafe fn finish_legacy_fixture(pool: &Pool, owner: CreateNameFixtureOwner) {
    assert!(native::mark_file_unbound_exact(pool.inst, owner.file_id, owner.file, owner.binding));
    native::retire_file_storage(pool.inst, owner.file_id, owner.file).unwrap();
    native::acknowledge_file_storage_retirement(
        pool.inst, owner.file_id, owner.file, owner.file_generation,
    ).unwrap();
}

unsafe fn reconcile_create_name_fixture(
    pool: &Pool, owner: CreateNameFixtureOwner, retiring: bool,
    allow: impl FnMut(nt_io_manager::source_irp_auxiliary::SourcePoolAllocationIdentity) -> bool,
) -> Result<(), nt_status::NtStatus> {
    native::reconcile_create_name(
        pool.inst, owner.file_id, owner.file, owner.binding, Some(owner.canonical_irp),
        retiring, allow,
    )
}

fn free_state(pool: &Pool, address: u64) -> Option<bool> {
    let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
    unsafe { hosted_instance_pool_allocation_is_free_unlocked(pool.inst, address) }
}

#[test]
fn exact_bound_create_defers_constructor_name_retirement_until_replacement_is_owned() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(910, 1), cookie: 910,
    };
    let pool = Pool::new(domain, 24, 0x910000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 910);
        assert_eq!(native::file_storage_bound_generation(pool.inst, owner.file_id, owner.file), Some(3));
        assert!(!native::has_pending_create_name_for_terminal(Some(owner.file_id), owner.canonical_irp));
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        let mut foreign_irp = owner;
        foreign_irp.canonical_irp += 1;
        assert_eq!(active_create_name_free(pool.inst, foreign_irp, owner.name), nt_status::NtStatus::DEVICE_BUSY);
        assert!(native::generic_free_admission(pool.inst, owner.name).is_err());
        assert!(!native::mark_file_unbound_exact(pool.inst, owner.file_id, owner.file, owner.binding));
        assert_eq!(native::retire_file_storage(pool.inst, owner.file_id, owner.file), Err(nt_status::NtStatus::DEVICE_BUSY));
        assert_eq!(free_state(&pool, owner.name), Some(false));
        assert_eq!(free_state(&pool, owner.file), Some(false));
        assert_eq!(native::pending_create_name_for_file(pool.inst, owner.file_id, owner.canonical_irp), Ok(Some((owner.file, owner.binding))));
        assert!(native::pending_create_name_for_file(pool.inst, owner.file_id, foreign_irp.canonical_irp).is_err());
        assert!(native::has_pending_create_name_for_terminal(Some(owner.file_id), owner.canonical_irp));
        assert!(native::has_pending_create_name_for_terminal(Some(owner.file_id), foreign_irp.canonical_irp));
        assert!(native::has_pending_create_name_for_terminal(Some(owner.file_id + 1), owner.canonical_irp));
        assert!(native::has_pending_create_name_for_terminal(None, owner.canonical_irp));
        assert!(!native::has_pending_create_name_for_terminal(Some(owner.file_id + 1), foreign_irp.canonical_irp));
        assert!(!native::has_pending_create_name_for_terminal(None, 0));
        write_unaligned((pool.inst.exec_pool_va + PAYLOAD + 0x60) as *mut u64, replacement);
        assert_eq!(reconcile_create_name_fixture(&pool, owner, false, |_| true), Ok(()), "valid exact replacement must reconcile before terminal delivery");
        assert_eq!(free_state(&pool, owner.name), Some(true));
        assert_eq!(free_state(&pool, replacement), Some(false));
        assert!(native::generic_free_admission(pool.inst, replacement).is_err());
        assert_eq!(native::file_storage_bound_generation(pool.inst, owner.file_id, owner.file), Some(3));
        assert_eq!(native::pending_create_name_for_file(pool.inst, owner.file_id, owner.canonical_irp), Ok(None));
        assert!(!native::has_pending_create_name_for_terminal(Some(owner.file_id), owner.canonical_irp));
        assert!(!native::has_pending_create_name_for_terminal(None, owner.canonical_irp));
        assert_eq!(reconcile_create_name_fixture(&pool, owner, false, |_| true), Ok(()));
        finish_legacy_fixture(&pool, owner);
        assert_eq!(free_state(&pool, replacement), Some(true));
        assert_eq!(free_state(&pool, owner.file), Some(true));
        assert_eq!(free_state(&pool, owner.name), Some(true));
        native::require_no_file_storage(pool.inst).unwrap();
    }
}

#[test]
fn create_name_replacement_is_retained_across_old_free_refusal() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(913, 1), cookie: 913,
    };
    let pool = Pool::new(domain, 24, 0x913000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 913);
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        write_unaligned((pool.inst.exec_pool_va + PAYLOAD + 0x60) as *mut u64, replacement);
        REFUSE_DMA_FREE.with(|refuse| refuse.set(Some(owner.name)));
        let refused = reconcile_create_name_fixture(&pool, owner, false, |_| true);
        REFUSE_DMA_FREE.with(|refuse| refuse.set(None));
        assert!(refused.is_err());
        assert_eq!(free_state(&pool, owner.name), Some(false));
        assert_eq!(free_state(&pool, replacement), Some(false));
        assert!(native::generic_free_admission(pool.inst, owner.name).is_err());
        assert!(native::generic_free_admission(pool.inst, replacement).is_err(), "staged replacement stays protected on refused old free");
        assert!(native::has_pending_create_name_for_terminal(Some(owner.file_id), owner.canonical_irp));
        assert!(native::has_pending_create_name_for_terminal(None, owner.canonical_irp));
        assert!(!native::mark_file_unbound_exact(pool.inst, owner.file_id, owner.file, owner.binding));
        // A stale generation at the same new address cannot complete a retained adoption.
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            write_volatile((pool.inst.exec_pool_va + replacement - FSD_POOL_VADDR - 8) as *mut u64, 92);
        }
        assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
        assert_eq!(free_state(&pool, owner.name), Some(false));
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            write_volatile((pool.inst.exec_pool_va + replacement - FSD_POOL_VADDR - 8) as *mut u64, 26);
        }
        assert_eq!(reconcile_create_name_fixture(&pool, owner, false, |_| true), Ok(()));
        finish_legacy_fixture(&pool, owner);
        assert_eq!(free_state(&pool, owner.name), Some(true));
        assert_eq!(free_state(&pool, replacement), Some(true));
        assert_eq!(free_state(&pool, owner.file), Some(true));
        native::require_no_file_storage(pool.inst).unwrap();
    }
}

#[test]
fn create_name_reconciliation_rejects_malformed_or_foreign_replacement() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(914, 1), cookie: 914,
    };
    let pool = Pool::new(domain, 24, 0x914000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 914);
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        let exec = pool.inst.exec_pool_va + PAYLOAD;
        for address in [owner.file, owner.name, replacement + 2, 0] {
            write_unaligned((exec + 0x60) as *mut u64, address);
            assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
            assert_eq!(free_state(&pool, owner.name), Some(false));
        }
        write_unaligned((exec + 0x60) as *mut u64, replacement);
        write_unaligned((exec + 0x5a) as *mut u16, 0x102);
        assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
        write_unaligned((exec + 0x5a) as *mut u16, 4);
        write_unaligned((exec + 0x58) as *mut u16, 3);
        assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
        write_unaligned((exec + 0x58) as *mut u16, 4);
        let mut foreign_irp = owner; foreign_irp.canonical_irp += 1;
        assert!(reconcile_create_name_fixture(&pool, foreign_irp, false, |_| true).is_err());
        assert!(reconcile_create_name_fixture(&pool, owner, false, |identity| identity.component_address != replacement).is_err());
        assert_eq!(free_state(&pool, owner.name), Some(false));
        assert_eq!(free_state(&pool, replacement), Some(false));
        assert!(!native::mark_file_unbound_exact(pool.inst, owner.file_id, owner.file, owner.binding));
        let mut pin = native::pin_temporary_pool_range(pool.inst, replacement, 4).unwrap();
        assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
        assert_eq!(free_state(&pool, owner.name), Some(false));
        native::release_temporary_pool_pin(&mut pin).unwrap();
        assert_eq!(reconcile_create_name_fixture(&pool, owner, false, |_| true), Ok(()));
        finish_legacy_fixture(&pool, owner);
        assert_eq!(free_state(&pool, owner.name), Some(true));
        assert_eq!(free_state(&pool, owner.file), Some(true));
        assert_eq!(free_state(&pool, replacement), Some(true));
        native::require_no_file_storage(pool.inst).unwrap();
    }
}

#[test]
fn failed_create_retires_original_name_without_replacement() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(915, 1), cookie: 915,
    };
    let pool = Pool::new(domain, 24, 0x915000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 915);
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        assert!(reconcile_create_name_fixture(&pool, owner, false, |_| true).is_err());
        assert_eq!(reconcile_create_name_fixture(&pool, owner, true, |_| true), Ok(()));
        finish_legacy_fixture(&pool, owner);
        assert_eq!(free_state(&pool, owner.name), Some(true));
        assert_eq!(free_state(&pool, owner.file), Some(true));
        assert_eq!(free_state(&pool, replacement), Some(false));
        native::require_no_file_storage(pool.inst).unwrap();
    }
}

#[test]
fn scoped_create_name_free_controls_keep_other_owners_fenced() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(911, 1), cookie: 911,
    };
    let pool = Pool::new(domain, 24, 0x911000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 911);
        let mut wrong_file = owner; wrong_file.file_id += 1;
        let mut wrong_bind = owner; wrong_bind.binding += 1;
        let mut wrong_generation = owner; wrong_generation.name_generation += 1;
        let mut foreign = pool.inst;
        foreign.domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId::new(912, 1), cookie: 912,
        };
        for (inst, proof, requested) in [
            (pool.inst, wrong_file, owner.name),
            (pool.inst, wrong_bind, owner.name),
            (pool.inst, wrong_generation, owner.name),
            (foreign, owner, owner.name),
            (pool.inst, owner, owner.file),
            (pool.inst, owner, owner.name + 1),
        ] {
            let status = active_create_name_free(inst, proof, requested);
            assert_ne!(status, nt_status::NtStatus::PENDING);
            assert_ne!(status, nt_status::NtStatus::SUCCESS);
        }
        // Change the *physical* generation while the captured row still names
        // the old one. Numeric address equality cannot prove the same allocation.
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            write_volatile((pool.inst.exec_pool_va + owner.name - FSD_POOL_VADDR - 8) as *mut u64, 91);
        }
        let status = active_create_name_free(pool.inst, owner, owner.name);
        assert_ne!(status, nt_status::NtStatus::PENDING);
        assert_ne!(status, nt_status::NtStatus::SUCCESS);
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            write_volatile((pool.inst.exec_pool_va + owner.name - FSD_POOL_VADDR - 8) as *mut u64, owner.name_generation);
        }
        // A mutable descriptor alone is not a name transfer.
        write_unaligned((pool.inst.exec_pool_va + PAYLOAD + 0x60) as *mut u64, replacement);
        let status = active_create_name_free(pool.inst, owner, owner.name);
        assert_ne!(status, nt_status::NtStatus::PENDING);
        assert_ne!(status, nt_status::NtStatus::SUCCESS);
        assert!(native::generic_free_admission(pool.inst, owner.file).is_err());
        assert!(native::generic_free_admission(pool.inst, owner.name).is_err());
        drop(native::generic_free_admission(pool.inst, replacement).unwrap());
        {
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, owner.name), Some(false));
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, owner.file), Some(false));
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, replacement), Some(false));
        }
        finish_legacy_fixture(&pool, owner);
    }
}

#[test]
fn disk_vpb_is_allocated_by_executive_and_retired_by_exact_owner() {
    // Refused physical retirement intentionally retains a process-global catalog row. Run
    // this scenario in its own test process so the retained row cannot affect other fixtures.
    if std::env::var_os("NTOS_VPB_ISOLATED").is_none() {
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "disk_vpb_is_allocated_by_executive_and_retired_by_exact_owner"])
            .env("NTOS_VPB_ISOLATED", "1")
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let _serial = TEST_LOCK.lock().unwrap();
    let mut io = IoManager::new(MockObjectPort::new());
    let driver = io.create_driver(
        &NtPath::parse_str(r"\Driver\VpbOwner").unwrap(),
        Box::new(MockDriverBackend::new()),
    ).unwrap();
    let device = io.create_device(driver, None, DeviceType::DISK,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let domain = io.register_hosted_domain();
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    let pool = Pool::new(domain, 97, 0xe000);
    unsafe {
        populate_device_driver_list(&pool);
        let device_exec = pool.inst.exec_pool_va + PAYLOAD;
        write_unaligned((device_exec + 0x48) as *mut u32, DeviceType::DISK.0);
        native::protect_allocation(pool.inst, ADDRESS).unwrap();

        // A provider-selected pool allocation with a plausible VPB header is not authority.
        let forged = hosted_instance_pool_alloc_unlocked_for_test(pool.inst, 0x60);
        let forged_identity = native::capture_allocation(pool.inst, forged).unwrap();
        let forged_exec = pool.inst.exec_pool_va + (forged - FSD_POOL_VADDR);
        nt_io_manager::write_wdm_vpb(
            core::slice::from_raw_parts_mut(forged_exec as *mut u8, 0x60), ADDRESS,
        ).unwrap();
        write_unaligned((device_exec + 0x38) as *mut u64, forged);
        assert_eq!(native::stage_device_projection(pool.inst, ADDRESS,
            native::DeviceListOwner::Linked, DeviceType::DISK.0),
            Err(nt_status::NtStatus::INVALID_PARAMETER));
        write_unaligned((device_exec + 0x38) as *mut u64, 0);
        assert!(hosted_instance_pool_free_for_test(pool.inst, forged));

        native::stage_device_projection(pool.inst, ADDRESS,
            native::DeviceListOwner::Linked, DeviceType::DISK.0).unwrap();
        let vpb = read_unaligned((device_exec + 0x38) as *const u64);
        assert_ne!(vpb, 0);
        assert_ne!(native::capture_allocation(pool.inst, vpb).unwrap(), forged_identity,
            "root may reuse the address but must capture its new generation");
        let vpb_exec = pool.inst.exec_pool_va + (vpb - FSD_POOL_VADDR);
        assert_eq!(read_unaligned(vpb_exec as *const i16), 10);
        assert_eq!(read_unaligned((vpb_exec + 2) as *const u16), 0x60);
        assert_eq!(read_unaligned((vpb_exec + 0x10) as *const u64), ADDRESS);
        assert!(native::generic_free_admission(pool.inst, vpb).is_err());

        // A file system that gives up a volume puts its spare block into the device and frees the
        // first one. What stands in the device then belongs to the device.
        let spare = hosted_instance_pool_alloc_unlocked_for_test(pool.inst, 0x60);
        let small = hosted_instance_pool_alloc_unlocked_for_test(pool.inst, 0x10);
        for refused in [small, spare + 8, ADDRESS] {
            write_unaligned((device_exec + 0x38) as *mut u64, refused);
            assert!(native::generic_free_admission(pool.inst, vpb).is_err(), "{refused:#x}");
        }
        assert!(hosted_instance_pool_free_for_test(pool.inst, small));
        write_unaligned((device_exec + 0x38) as *mut u64, spare);
        assert!(native::generic_free_admission(pool.inst, spare).is_ok(), "not yet the device's");
        assert!(native::generic_free_admission(pool.inst, vpb).is_ok());
        assert!(hosted_instance_pool_free_for_test(pool.inst, vpb));
        assert!(native::generic_free_admission(pool.inst, spare).is_err());
        let vpb = spare;
        let registration = io_manager_mut().bind_hosted_device_pointer(domain, ADDRESS, device).unwrap();
        native::record_accepted_registration(pool.inst, registration).unwrap();
        io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
        io_manager_mut().destroy_device(device).unwrap();

        // Public WDM fields are writable; retirement follows the recorded allocation identity.
        write_unaligned((device_exec + 0x38) as *mut u64, 0);
        retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
            retirement::CanonicalRetirement::Retired { registration }, None).unwrap();
        let _lock = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, vpb), Some(true));
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(pool.inst, ADDRESS), Some(true));
    }
    assert!(native::instance_quiesced(pool.inst));

    let refused_device = io_manager_mut().create_device(driver, None, DeviceType::DISK,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let refused_domain = io_manager_mut().register_hosted_domain();
    let refused = Pool::new(refused_domain, 98, 0xe100);
    unsafe {
        populate_device_driver_list(&refused);
        let device_exec = refused.inst.exec_pool_va + PAYLOAD;
        write_unaligned((device_exec + 0x48) as *mut u32, DeviceType::DISK.0);
        native::protect_allocation(refused.inst, ADDRESS).unwrap();
        native::stage_device_projection(refused.inst, ADDRESS,
            native::DeviceListOwner::Linked, DeviceType::DISK.0).unwrap();
        let vpb = read_unaligned((device_exec + 0x38) as *const u64);
        let registration = io_manager_mut().bind_hosted_device_pointer(refused_domain,
            ADDRESS, refused_device).unwrap();
        native::record_accepted_registration(refused.inst, registration).unwrap();
        io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
        io_manager_mut().destroy_device(refused_device).unwrap();
        REFUSE_DEVICE_FREE.with(|flag| flag.set(true));
        let result = retirement::retire_hosted_device_projection(refused.inst, ADDRESS,
            retirement::CanonicalRetirement::Retired { registration }, None);
        REFUSE_DEVICE_FREE.with(|flag| flag.set(false));
        assert_eq!(result, Err(nt_status::NtStatus::UNSUCCESSFUL));
        let _lock = hosted_instance_pool_lock(refused.inst.exec_pool_va).unwrap();
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(refused.inst, vpb), Some(false));
        assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(refused.inst, ADDRESS), Some(false));
        drop(_lock);
        assert!(native::generic_free_admission(refused.inst, vpb).is_err());
    }
    // The refused effect retains exact pending ownership and therefore its backing pool.
    std::mem::forget(refused);
}

unsafe fn hosted_instance_pool_alloc_unlocked_for_test(inst: DriverInstance, size: u64) -> u64 {
    let _lock = hosted_instance_pool_lock(inst.exec_pool_va).unwrap();
    hosted_instance_pool_alloc_unlocked(inst, size).unwrap()
}

unsafe fn hosted_instance_pool_free_for_test(inst: DriverInstance, address: u64) -> bool {
    let _lock = hosted_instance_pool_lock(inst.exec_pool_va).unwrap();
    hosted_instance_pool_free_unlocked(inst, address)
}

#[test]
fn actual_adapter_protects_exact_allocations_and_retains_uncertain_retirement() {
    let _serial = TEST_LOCK.lock().unwrap();
    // One scenario owns the real adapter's process-global catalog and all backing pools.
    let mut io = IoManager::new(MockObjectPort::new());
    let driver = io.create_driver(
        &NtPath::parse_str(r"\Driver\PoolAdapter").unwrap(),
        Box::new(MockDriverBackend::new()),
    ).unwrap();
    let device = io.create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let logical = io.register_hosted_domain();
    let physical = io.register_hosted_domain();
    let registration = io.bind_hosted_device_pointer(logical, ADDRESS, device).unwrap();
    let pool = Pool::new(physical, 7, 0x1000);
    unsafe {
        let bump = pool.inst.exec_pool_va as *mut u64;
        write_volatile(bump, FSD_POOL_FRAMES * 0x1000 + 8);
        assert_eq!(native::capture_allocation(pool.inst, ADDRESS),
            Err(nt_status::NtStatus::INVALID_PARAMETER));
        write_volatile(bump, PAYLOAD + CAPACITY);
        let unused = DriverInstance { used: false, ..pool.inst };
        assert_eq!(native::capture_allocation(unused, ADDRESS),
            Err(nt_status::NtStatus::ACCESS_DENIED));
        // Plausible header words inside a payload cannot create allocation authority.
        write_volatile((pool.inst.exec_pool_va + PAYLOAD + 16) as *mut u64, 0x100);
        write_volatile((pool.inst.exec_pool_va + PAYLOAD + 24) as *mut u64, 99);
        assert_eq!(native::protect_allocation(pool.inst, ADDRESS + 32),
            Err(nt_status::NtStatus::INVALID_PARAMETER));
        assert!(native::instance_quiesced(pool.inst));
        drop(native::generic_free_admission(pool.inst, ADDRESS).unwrap());
        native::protect_allocation(pool.inst, ADDRESS).unwrap();
        assert!(native::generic_free_admission(pool.inst, ADDRESS).is_err());
        assert!(native::generic_free_admission(pool.inst, ADDRESS + CAPACITY - 1).is_err());
        populate_device_driver_list(&pool);
        native::stage_device_projection(pool.inst, ADDRESS, native::DeviceListOwner::Linked, DeviceType::UNKNOWN.0).unwrap();
        native::record_accepted_registration(pool.inst, registration).unwrap();
        native::publish_registration(pool.inst, registration).unwrap();
        assert!(native::generic_free_admission(pool.inst, ADDRESS).is_err());

        let captured = native::capture_allocation(pool.inst, ADDRESS).unwrap();
        pool.set_generation(8);
        assert_eq!(native::protect_allocation_exact(pool.inst, ADDRESS, Some(captured)),
            Err(nt_status::NtStatus::INVALID_PARAMETER));
        assert!(native::admit_retirement(pool.inst, ADDRESS, Some(registration)).is_err());
        assert!(native::protects_allocation(pool.inst, ADDRESS));
        pool.set_generation(7);
        assert!(native::admit_retirement(pool.inst, ADDRESS, None).is_err());

        // The adapter's registration observation is not canonical teardown permission.
        // Drain the real projection and canonical Device before the trusted free effect.
        io.retire_hosted_device_pointer(registration).unwrap();
        io.destroy_device(device).unwrap();

        EVENTS.with(|events| events.borrow_mut().clear());
        let retirement = native::admit_retirement(pool.inst, ADDRESS, Some(registration)).unwrap();
        assert!(pool.free_locked(true));
        // The actual adapter ACK executes while its original pool lock is still held.
        native::finish_retirement(retirement).unwrap();
        EVENTS.with(|events| assert_eq!(&*events.borrow(), &["lock", "free", "unlock"]));
        assert!(native::instance_quiesced(pool.inst));
        drop(native::generic_free_admission(pool.inst, ADDRESS).unwrap());

        let uncertain_domain = io.register_hosted_domain();
        let uncertain = Pool::new(uncertain_domain, 11, 0x2000);
        native::protect_allocation(uncertain.inst, ADDRESS).unwrap();
        let before = uncertain._bytes.to_vec();
        let retirement = native::admit_retirement(uncertain.inst, ADDRESS, None).unwrap();
        assert!(!uncertain.free_locked(false));
        drop(retirement); // Refused/uncertain effect: no ACK, no replay authority.
        assert_eq!(&*uncertain._bytes, before.as_slice());
        assert!(native::protects_allocation(uncertain.inst, ADDRESS));
        assert!(!native::instance_quiesced(uncertain.inst));
        assert!(native::generic_free_admission(uncertain.inst, ADDRESS).is_err());
        assert!(native::admit_retirement(uncertain.inst, ADDRESS, None).is_err());
        assert_eq!(&*uncertain._bytes, before.as_slice());

        // A distinct real physical arena can own the same component numeric address.
        let foreign_domain = io.register_hosted_domain();
        let foreign = Pool::new(foreign_domain, 11, 0x3000);
        drop(native::generic_free_admission(foreign.inst, ADDRESS).unwrap());
        native::protect_allocation(foreign.inst, ADDRESS).unwrap();
        let retirement = native::admit_retirement(foreign.inst, ADDRESS, None).unwrap();
        assert!(foreign.free_locked(true));
        native::finish_retirement(retirement).unwrap();
        assert!(native::instance_quiesced(foreign.inst));
        assert!(native::protects_allocation(uncertain.inst, ADDRESS));

        // A private graph member may be freed only with the allocation captured at creation.
        // A reused address with a new pool generation cannot acknowledge the old owner.
        let member_domain = io.register_hosted_domain();
        let member = Pool::new(member_domain, 17, 0x7000);
        let captured = native::capture_allocation(member.inst, ADDRESS).unwrap();
        member.set_generation(18);
        assert!(!native::free_captured_allocation(member.inst, captured));
        {
            let _pool = hosted_instance_pool_lock(member.inst.exec_pool_va).unwrap();
            assert_eq!(hosted_instance_pool_allocation_is_free_unlocked(member.inst, ADDRESS), Some(false));
        }
        member.set_generation(17);
        assert!(native::free_captured_allocation(member.inst, captured));
        assert!(!native::free_captured_allocation(member.inst, captured));
        // Leak only uncertain backing: actual retained catalog authority must not outlive it.
        std::mem::forget(uncertain);
    }
    MANAGER.with(|manager| manager.set(&mut io));
    let _manager_scope = ManagerScope;
    unsafe { publication_failure_preserves_canonical_owner(driver); }
    unsafe { late_rebind_refuses_actual_physical_retirement(driver); }
    unsafe { malformed_device_preflight_does_not_enter_retirement(); }
    unsafe { undersized_device_preflight_never_reads_past_allocation(); }
    unsafe { stale_registration_cannot_retire_new_unregistered_storage(driver); }
    unsafe { cleared_driver_pointer_cannot_leave_a_freed_device_in_the_driver_list(driver); }
    unsafe { unlinked_pdo_with_no_driver_list_can_retire(driver); }
    unsafe { refused_free_keeps_device_list_and_pdo_attachment(driver); }
}

unsafe fn refused_free_keeps_device_list_and_pdo_attachment(driver: nt_io_manager::DriverId) {
    let device = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let logical = io_manager_mut().register_hosted_domain();
    let physical = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(physical, 73, 0xc000);
    let exec = pool.inst.exec_pool_va;
    let driver_address = populate_device_driver_list(&pool);
    let device_exec = exec + PAYLOAD;
    let pdo_address = driver_address + 0x200 + 16;
    let pdo_exec = device_exec + CAPACITY + 16 + 0x200 + 16;
    write_volatile(exec as *mut u64, PAYLOAD + CAPACITY + 16 + 0x200 + 16 + 0x200);
    write_volatile((pdo_exec - 16) as *mut u64, 0x200);
    write_volatile((pdo_exec - 8) as *mut u64, 74);
    write_unaligned(pdo_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((pdo_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    write_unaligned((pdo_exec + 0x18) as *mut u64, ADDRESS);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    native::protect_allocation(pool.inst, pdo_address).unwrap();
    native::stage_device_projection(pool.inst, ADDRESS, native::DeviceListOwner::Linked, DeviceType::UNKNOWN.0).unwrap();
    let registration = io_manager_mut().bind_hosted_device_pointer(logical, ADDRESS, device).unwrap();
    native::record_accepted_registration(pool.inst, registration).unwrap();
    io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
    io_manager_mut().destroy_device(device).unwrap();

    let before = pool._bytes.to_vec();
    REFUSE_DEVICE_FREE.with(|refuse| refuse.set(true));
    let result = retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, Some(pdo_address));
    REFUSE_DEVICE_FREE.with(|refuse| refuse.set(false));
    assert_eq!(result, Err(nt_status::NtStatus::UNSUCCESSFUL));
    assert_eq!(&*pool._bytes, before.as_slice(), "refused free must preserve every native link and header");
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    assert_eq!(native::accepted_registration(pool.inst, ADDRESS), Ok(Some(registration)));
    // The entered retirement retains authority and cannot be replayed after a failed effect.
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, Some(pdo_address)),
        Err(nt_status::NtStatus::DEVICE_BUSY));
    std::mem::forget(pool);
}

unsafe fn undersized_device_preflight_never_reads_past_allocation() {
    let domain = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(domain, 59, 0x8100);
    write_volatile(pool.inst.exec_pool_va as *mut u64, PAYLOAD + 2);
    write_volatile((pool.inst.exec_pool_va + POOL_DATA_OFF) as *mut u64, 2);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    let before = pool._bytes.to_vec();
    let base = (pool.inst.exec_pool_va + PAYLOAD) as usize;
    GUARDED_READ.with(|guard| guard.set(Some((base, base + 2))));
    let result = retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::ConfirmedUnbound { domain }, None);
    GUARDED_READ.with(|guard| guard.set(None));
    assert_eq!(result, Err(nt_status::NtStatus::INVALID_PARAMETER));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    std::mem::forget(pool);
}

unsafe fn unlinked_pdo_with_no_driver_list_can_retire(driver: nt_io_manager::DriverId) {
    let device = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let domain = io_manager_mut().register_hosted_domain();
    let physical = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(physical, 71, 0xb000);
    let device_exec = pool.inst.exec_pool_va + PAYLOAD;
    write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    write_unaligned((device_exec + 0x48) as *mut u32, DeviceType::UNKNOWN.0);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    native::stage_device_projection(pool.inst, ADDRESS,
        native::DeviceListOwner::Unlinked, DeviceType::UNKNOWN.0).unwrap();
    let registration = io_manager_mut().bind_hosted_device_pointer(domain, ADDRESS, device).unwrap();
    native::record_accepted_registration(pool.inst, registration).unwrap();
    io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
    io_manager_mut().destroy_device(device).unwrap();
    // A provider may write the projected header after its unlinked ownership was accepted.
    // That must not turn a fabricated list successor into a physical-free permission.
    write_unaligned((device_exec + 0x10) as *mut u64, ADDRESS + CAPACITY + 16);
    let before = pool._bytes.to_vec();
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, None),
        Err(nt_status::NtStatus::INVALID_PARAMETER));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    write_unaligned((device_exec + 0x10) as *mut u64, 0);
    retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, None).unwrap();
    assert!(native::instance_quiesced(pool.inst));
}

unsafe fn cleared_driver_pointer_cannot_leave_a_freed_device_in_the_driver_list(
    driver: nt_io_manager::DriverId,
) {
    let device = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let domain = io_manager_mut().register_hosted_domain();
    let physical = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(physical, 67, 0xa000);
    let exec = pool.inst.exec_pool_va;
    let device_exec = exec + PAYLOAD;
    let driver_address = ADDRESS + CAPACITY + 16;
    let driver_exec = exec + PAYLOAD + CAPACITY + 16;
    write_volatile(exec as *mut u64, PAYLOAD + CAPACITY + 16 + 0x200);
    write_volatile((driver_exec - 8) as *mut u64, 68);
    write_volatile((driver_exec - 16) as *mut u64, 0x200);
    write_unaligned(driver_exec as *mut i16, WDM_X64_IO_TYPE_DRIVER);
    write_unaligned((driver_exec + 8) as *mut u64, ADDRESS);
    write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    write_unaligned((device_exec + 8) as *mut u64, driver_address);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    write_unaligned((device_exec + 8) as *mut u64, 0);
    assert_eq!(native::stage_device_projection(pool.inst, ADDRESS, native::DeviceListOwner::Linked, 0),
        Err(nt_status::NtStatus::INVALID_PARAMETER));
    write_unaligned((device_exec + 8) as *mut u64, driver_address);
    native::stage_device_projection(pool.inst, ADDRESS, native::DeviceListOwner::Linked, 0).unwrap();
    let registration = io_manager_mut().bind_hosted_device_pointer(domain, ADDRESS, device).unwrap();
    native::record_accepted_registration(pool.inst, registration).unwrap();
    io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
    io_manager_mut().destroy_device(device).unwrap();

    // The provider can mutate the projected header. It cannot thereby erase the original
    // driver's live DeviceObject list link and grant physical-free authority.
    write_unaligned((device_exec + 8) as *mut u64, 0);
    let before = pool._bytes.to_vec();
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, None),
        Err(nt_status::NtStatus::INVALID_PARAMETER));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    write_unaligned((device_exec + 8) as *mut u64, driver_address);
    retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration }, None).unwrap();
    assert_eq!(read_unaligned((driver_exec + 8) as *const u64), 0);
    assert!(native::instance_quiesced(pool.inst));
}

unsafe fn stale_registration_cannot_retire_new_unregistered_storage(
    driver: nt_io_manager::DriverId,
) {
    let device = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let logical = io_manager_mut().register_hosted_domain();
    let stale = io_manager_mut().bind_hosted_device_pointer(logical, ADDRESS, device).unwrap();
    io_manager_mut().retire_hosted_device_pointer(stale).unwrap();
    io_manager_mut().destroy_device(device).unwrap();

    let physical = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(physical, 61, 0x9000);
    let device_exec = pool.inst.exec_pool_va + PAYLOAD;
    write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    assert_eq!(native::registration(pool.inst, ADDRESS).unwrap(), None);
    let before = pool._bytes.to_vec();
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration: stale }, None),
        Err(nt_status::NtStatus::INVALID_HANDLE));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::ConfirmedUnbound { domain: logical }, None).unwrap();
    assert!(native::instance_quiesced(pool.inst));
}

unsafe fn malformed_device_preflight_does_not_enter_retirement() {
    let domain = io_manager_mut().register_hosted_domain();
    let pool = Pool::new(domain, 53, 0x8000);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    let device_exec = pool.inst.exec_pool_va + PAYLOAD;
    write_unaligned(device_exec as *mut i16, WDM_X64_IO_TYPE_DEVICE);
    write_unaligned((device_exec + 2) as *mut u16, 0);
    let before = pool._bytes.to_vec();
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::ConfirmedUnbound { domain }, None),
        Err(nt_status::NtStatus::INVALID_PARAMETER));
    assert_eq!(&*pool._bytes, before.as_slice(), "rejected preflight has no native effect");
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    write_unaligned((device_exec + 2) as *mut u16, WDM_X64_DEVICE_OBJECT_SIZE as u16);
    retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::ConfirmedUnbound { domain }, None)
        .expect("no-effect preflight refusal preserves exact retirement authority");
    assert!(native::instance_quiesced(pool.inst));
}

unsafe fn late_rebind_refuses_actual_physical_retirement(driver: nt_io_manager::DriverId) {
    let device = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let domain = io_manager_mut().register_hosted_domain();
    let physical = io_manager_mut().register_hosted_domain();
    assert_ne!(domain, physical);
    let pool = Pool::new(physical, 43, 0x6000);
    populate_device_driver_list(&pool);
    native::protect_allocation(pool.inst, ADDRESS).unwrap();
    let original = io_manager_mut().bind_hosted_device_pointer(domain, ADDRESS, device).unwrap();
    // Model accepted bind followed by refused catalog publication: the physical owner still
    // records the exact accepted token before the later attach can fail.
    native::stage_device_projection(pool.inst, ADDRESS, native::DeviceListOwner::Linked, DeviceType::UNKNOWN.0).unwrap();
    native::record_accepted_registration(pool.inst, original).unwrap();
    assert_eq!(native::registration(pool.inst, ADDRESS).unwrap(), None);
    assert_eq!(native::accepted_registration(pool.inst, ADDRESS).unwrap(), Some(original));
    io_manager_mut().retire_hosted_device_pointer(original).unwrap();
    let rebound = io_manager_mut().bind_hosted_device_pointer(domain, ADDRESS, device).unwrap();
    assert_ne!(rebound, original);
    let mut pin = io_manager_mut().retain_hosted_device_projection_reference(rebound).unwrap();
    let before = pool._bytes.to_vec();
    // Old PDO cleanup cleared its canonical token and passed the catalog's None. Execute the
    // actual native helper: a new live registration must refuse before any pool or link stores.
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::ConfirmedUnbound { domain }, None),
        Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert_eq!(io_manager_mut().hosted_device_pointer_registration(domain, ADDRESS), Some(rebound));
    assert!(native::protects_allocation(pool.inst, ADDRESS));
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration: original }, None),
        Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(&*pool._bytes, before.as_slice());
    io_manager_mut().release_hosted_device_projection_reference(&mut pin).unwrap();
    io_manager_mut().retire_hosted_device_pointer(rebound).unwrap();
    io_manager_mut().bind_hosted_device_identity(domain, ADDRESS, device).unwrap();
    assert_eq!(io_manager_mut().hosted_device_pointer_registration(domain, ADDRESS), None);
    assert_eq!(retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration: original }, None),
        Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(&*pool._bytes, before.as_slice());
    assert!(io_manager_mut().unbind_hosted_device_identity(domain, ADDRESS, device));
    retirement::retire_hosted_device_projection(pool.inst, ADDRESS,
        retirement::CanonicalRetirement::Retired { registration: original }, None).unwrap();
    io_manager_mut().destroy_device(device).unwrap();
    assert!(native::instance_quiesced(pool.inst));
}

unsafe fn publication_failure_preserves_canonical_owner(driver: nt_io_manager::DriverId) {
    let first = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let other = io_manager_mut().create_device(driver, None, DeviceType::UNKNOWN,
        DeviceCharacteristics::empty(), DeviceFlags::empty(), 0).unwrap();
    let existing_domain = io_manager_mut().register_hosted_domain();
    let existing = Pool::new(existing_domain, 31, 0x4000);
    populate_device_driver_list(&existing);
    let registration = match publication::register_hosted_device_projection(
        existing.inst, existing_domain, ADDRESS, first,
    ) {
        Ok(registration) => registration,
        Err(_) => panic!("valid initial publication must succeed"),
    };
    let pin = io_manager_mut().retain_hosted_device_projection_reference(registration).unwrap();
    let before = existing._bytes.to_vec();
    let error = match publication::register_hosted_device_projection(
        existing.inst, existing_domain, ADDRESS, other,
    ) {
        Ok(_) => panic!("foreign Device must not replace existing registration"),
        Err(error) => error,
    };
    assert!(error.retained);
    assert_eq!(error.accepted_registration(), None);
    assert!(!error.cleanup_unbound);
    assert_eq!(io_manager_mut().hosted_device_pointer_registration(existing_domain, ADDRESS), Some(registration));
    assert_eq!(io_manager_mut().retire_hosted_device_pointer(registration), Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(&*existing._bytes, before.as_slice());
    assert!(native::generic_free_admission(existing.inst, ADDRESS).is_err());
    let mut pin = pin;
    io_manager_mut().release_hosted_device_projection_reference(&mut pin).unwrap();
    io_manager_mut().retire_hosted_device_pointer(registration).unwrap();
    io_manager_mut().destroy_device(first).unwrap();
    let retirement = native::admit_retirement(existing.inst, ADDRESS, Some(registration)).unwrap();
    assert!(existing.free_locked(true));
    native::finish_retirement(retirement).unwrap();

    let failed_domain = io_manager_mut().register_hosted_domain();
    let failed = Pool::new(failed_domain, 37, 0x5000);
    populate_device_driver_list(&failed);
    let before = failed._bytes.to_vec();
    REFUSE_PUBLICATION.with(|refuse| refuse.set(true));
    let result = publication::register_hosted_device_projection(failed.inst, failed_domain, ADDRESS, other);
    REFUSE_PUBLICATION.with(|refuse| refuse.set(false));
    let error = match result {
        Ok(_) => panic!("injected post-bind publication refusal must be observed"),
        Err(error) => error,
    };
    let accepted = ACCEPTED.with(|accepted| accepted.get()).expect("actual publish callback saw minted bind token");
    assert_eq!(error.status, nt_status::NtStatus::INSUFFICIENT_RESOURCES);
    assert!(error.retained);
    assert_eq!(io_manager_mut().hosted_device_pointer_registration(failed_domain, ADDRESS), Some(accepted));
    assert_eq!(io_manager_mut().retire_hosted_device_pointer(accepted), Err(nt_status::NtStatus::DEVICE_BUSY));
    assert_eq!(&*failed._bytes, before.as_slice());
    assert!(native::generic_free_admission(failed.inst, ADDRESS).is_err());
    // The exact accepted bind survives refusal; only its owner may retire it.
    assert_eq!(error.accepted_registration(), Some(accepted));
    assert!(!error.cleanup_unbound);
    let accepted = error.accepted_registration().expect("retained bind owner provenance");

    let mut pin = PUBLICATION_PIN.with(|held| held.borrow_mut().take()).unwrap();
    io_manager_mut().release_hosted_device_projection_reference(&mut pin).unwrap();
    io_manager_mut().retire_hosted_device_pointer(accepted).unwrap();
    io_manager_mut().destroy_device(other).unwrap();
    // Physical publication never completed, but the physical owner retained the accepted
    // canonical token. Retirement attaches that token under the same checked exclusion.
    assert_eq!(native::registration(failed.inst, ADDRESS).unwrap(), None);
    assert_eq!(native::accepted_registration(failed.inst, ADDRESS).unwrap(), Some(accepted));
    let retirement = native::admit_retirement(failed.inst, ADDRESS, Some(accepted)).unwrap();
    assert!(failed.free_locked(true));
    native::finish_retirement(retirement).unwrap();
}

#[test]
fn reparse_requires_bound_file_and_adopted_name_generations() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(918, 1),
        cookie: 918,
    };
    let pool = Pool::new(domain, 24, 0x918000);
    unsafe {
        let (owner, replacement) = populate_create_name_fixture(&pool, 918);
        let inspect = |binding| {
            native::with_reparse_file_storage(
                pool.inst, owner.file_id, owner.file, binding,
                |file, name| Ok((file.pool_generation, name.map(|n| (n.component_address, n.pool_generation)))),
            )
        };
        assert_eq!(inspect(owner.binding), Ok((24, None)));
        assert!(inspect(owner.binding + 1).is_err());
        assert_eq!(active_create_name_free(pool.inst, owner, owner.name), nt_status::NtStatus::PENDING);
        assert!(inspect(owner.binding).is_err());
        write_unaligned((pool.inst.exec_pool_va + PAYLOAD + 0x60) as *mut u64, replacement);
        reconcile_create_name_fixture(&pool, owner, false, |_| true).unwrap();
        assert_eq!(inspect(owner.binding), Ok((24, Some((replacement, 26)))));
        for (address, generation) in [(owner.file, 24), (replacement, 26)] {
            let header = (pool.inst.exec_pool_va + address - FSD_POOL_VADDR - 8) as *mut u64;
            {
                let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
                write_volatile(header, 99);
            }
            assert!(inspect(owner.binding).is_err());
            let _pool = hosted_instance_pool_lock(pool.inst.exec_pool_va).unwrap();
            write_volatile(header, generation);
        }
        finish_legacy_fixture(&pool, owner);
        assert!(inspect(owner.binding).is_err());
        native::require_no_file_storage(pool.inst).unwrap();
    }
}

/// A driver thread that is stopped inside its own allocator keeps the pool lock. Root still knows
/// where a pinned body is, because the pin alone keeps the allocation in place.
#[test]
fn a_pinned_body_is_found_while_a_stopped_thread_holds_the_pool() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(931, 1), cookie: 931,
    };
    let pool = Pool::new(domain, 40, 0x931000);
    let body = ADDRESS;
    unsafe {
        STOPPED_HOLDER.with(|held| held.set(true));
        assert!(matches!(
            native::try_pin_temporary_pool_range(pool.inst, body, 40),
            Err(native::PinRefusal::PoolBusy)
        ));
        STOPPED_HOLDER.with(|held| held.set(false));

        let mut pin = native::try_pin_temporary_pool_range(pool.inst, body, 40).unwrap();
        let mut unused = native::try_pin_temporary_pool_range(pool.inst, body, 40).unwrap();
        STOPPED_HOLDER.with(|held| held.set(true));
        let expected = pool.inst.exec_pool_va + (body - FSD_POOL_VADDR);
        assert_eq!(native::temporary_pool_pin_exec(&pin), Some(expected));
        native::abandon_unused_temporary_pool_pin(&mut unused).unwrap();
        assert_eq!(native::temporary_pool_pin_exec(&unused), None);
        // The free needs the pool. Refusing it changes nothing, so it can be asked again.
        assert!(native::retire_owned_temporary_pool_allocation(&mut pin).is_err());
        assert!(!native::temporary_pool_pin_uncertain(&pin));
        STOPPED_HOLDER.with(|held| held.set(false));
        native::retire_owned_temporary_pool_allocation(&mut pin).unwrap();
        assert_eq!(native::temporary_pool_pin_exec(&pin), None);
    }
    assert_eq!(free_state(&pool, body), Some(true));
}

#[test]
fn an_uncertain_pin_no_longer_leads_to_its_body() {
    let _serial = TEST_LOCK.lock().unwrap();
    let domain = HostedDomainIdentity {
        domain_id: nt_io_manager::HostedDomainId::new(932, 1), cookie: 932,
    };
    let pool = Pool::new(domain, 40, 0x932000);
    unsafe {
        let pin = native::try_pin_temporary_pool_range(pool.inst, ADDRESS, 40)
            .unwrap();
        assert!(native::retain_temporary_pool_pin_uncertain(&pin));
        assert_eq!(native::temporary_pool_pin_exec(&pin), None);
    }
}
