//! Early ownership of the canonical Ps and token stores, transferred once to the live handler.

use super::*;
use nt_user_host::bootstrap_store::BootstrapStore;
use nt_user_host::ps_object_security::{
    assign_process_object_security, assign_thread_object_security,
};

pub(crate) struct PsBootstrapSeed {
    pub ps: nt_user_host::ps_bootstrap::PsBootstrapState,
    pub pids: [nt_process::ProcessId; HOSTED_PROCESS_MANAGER_SEED_COUNT],
    pub main_tids: [nt_process::ThreadId; HOSTED_PROCESS_MANAGER_SEED_COUNT],
}

static mut BOOTSTRAP: BootstrapStore<PsBootstrapSeed> = BootstrapStore::new();

// These two initial objects live as long as the executive image. Providers alias its retained
// image frames; using the executive's private heap here would expose unrelated provider memory.
#[repr(C, align(4096))]
struct InitialObjectPage([u8; 4096]);

static mut INITIAL_PROCESS: InitialObjectPage = InitialObjectPage([0; 4096]);
static mut INITIAL_THREAD: InitialObjectPage = InitialObjectPage([0; 4096]);
static INITIAL_PROCESS_BODY: AtomicU64 = AtomicU64::new(0);
static mut INITIAL_SYSTEM_PROJECTION: Option<InitialSystemProjection> = None;
// PsIdleProcess and each processor's KPRCB->IdleThread share the same image-page lifetime.
static mut IDLE_PROCESS: InitialObjectPage = InitialObjectPage([0; 4096]);
static mut IDLE_THREADS: [InitialObjectPage; SYSTEM_PROCESSOR_CAPACITY] =
    [const { InitialObjectPage([0; 4096]) }; SYSTEM_PROCESSOR_CAPACITY];
static mut IDLE_PROJECTION: Option<IdleProjection> = None;

#[derive(Clone, Copy)]
pub(crate) struct InitialSystemProjection {
    pub identity: nt_process::InitialSystemIdentity,
    pub process_body: u64,
    pub thread_body: u64,
}

/// The Idle process and idle-thread bodies, in processor order, in executive-image pages that
/// every hosted driver's component address space maps.
#[derive(Clone, Copy)]
pub(crate) struct IdleProjection {
    pub process_body: u64,
    thread_bodies: [u64; SYSTEM_PROCESSOR_CAPACITY],
    thread_count: usize,
}

impl IdleProjection {
    pub(crate) fn thread_body(&self, processor: u32) -> Option<u64> {
        self.thread_bodies[..self.thread_count].get(processor as usize).copied()
    }
}

/// Published with, and fenced by, the initial System projection.
pub(crate) fn idle_projection() -> Option<IdleProjection> {
    if INITIAL_PROCESS_BODY.load(Ordering::Acquire) == 0 {
        return None;
    }
    unsafe { core::ptr::addr_of!(IDLE_PROJECTION).read() }
}

/// Immutable projection metadata, published before any provider can execute. It is not a grant
/// to impersonate System: root-issued call channels separately authenticate the logical caller.
pub(crate) fn initial_system_projection() -> Option<InitialSystemProjection> {
    if INITIAL_PROCESS_BODY.load(Ordering::Acquire) == 0 {
        return None;
    }
    unsafe { core::ptr::addr_of!(INITIAL_SYSTEM_PROJECTION).read() }
}

pub(crate) fn is_initial_system_process(body: u64) -> bool {
    body != 0 && INITIAL_PROCESS_BODY.load(Ordering::Acquire) == body
}

unsafe fn publish_initial_objects(
    ps: &mut nt_user_host::ps_bootstrap::PsBootstrapState,
) -> Result<(), u32> {
    use nt_kernel_abi::{ps_hosted_x64 as abi, GuestAddr};

    let (pm, _) = ps.managers_mut();
    let identity = pm.initial_system_identity().ok_or(0xc000_000du32)?;
    let image_file_name = pm.kernel_process_export_state(identity.process_id())
        .and_then(|state| state.eprocess_image_file_name())
        .ok_or(0xc000_000du32)?;
    let process = core::ptr::addr_of_mut!(INITIAL_PROCESS);
    let thread = core::ptr::addr_of_mut!(INITIAL_THREAD);
    abi::initialize_process(
        &mut (*process).0,
        abi::ProcessInitialization {
            body: GuestAddr(process as u64),
            process_id: u64::from(identity.process_id()),
            peb: GuestAddr(0),
            image_file_name,
            section_base_address: GuestAddr(0),
        },
    )
    .map_err(|_| 0xc000_000du32)?;
    abi::initialize_thread(
        &mut (*thread).0,
        abi::ThreadInitialization {
            body: GuestAddr(thread as u64),
            process_body: GuestAddr(process as u64),
            process_id: u64::from(identity.process_id()),
            thread_id: u64::from(identity.thread_id()),
            teb: GuestAddr(0),
            system_thread: true,
            suspend_count: 0,
        },
    )
    .map_err(|_| 0xc000_000du32)?;
    // Both fresh identities and storage belong to this unpublished seed. Publication cannot
    // collide with a hosted object; a failed invariant is fatal, never a partial live bootstrap.
    assert!(pm.publish_process_kernel_object(identity.process_id(), process as u64));
    assert!(pm.publish_thread_kernel_object(identity.thread_id(), thread as u64));
    let idle = publish_idle_objects(pm)?;
    ps_object_backing::initialize(identity)?;
    core::ptr::addr_of_mut!(IDLE_PROJECTION).write(Some(idle));
    core::ptr::addr_of_mut!(INITIAL_SYSTEM_PROJECTION).write(Some(InitialSystemProjection {
        identity,
        process_body: process as u64,
        thread_body: thread as u64,
    }));
    INITIAL_PROCESS_BODY.store(process as u64, Ordering::Release);
    Ok(())
}

/// Initialize PsIdleProcess and one idle thread per processor the PM was built for, then
/// publish them together. Like System's, these fresh bodies cannot collide with a hosted object.
unsafe fn publish_idle_objects(pm: &mut nt_process::ProcessManager) -> Result<IdleProjection, u32> {
    use nt_kernel_abi::{ps_hosted_x64 as abi, GuestAddr};

    let thread_count = pm.idle_process().ok_or(0xc000_000du32)?.thread_count() as usize;
    if thread_count == 0 || thread_count > SYSTEM_PROCESSOR_CAPACITY {
        return Err(0xc000_000d);
    }
    let process = core::ptr::addr_of_mut!(IDLE_PROCESS);
    abi::initialize_idle_process(&mut (*process).0, GuestAddr(process as u64))
        .map_err(|_| 0xc000_000du32)?;
    let mut thread_bodies = [0; SYSTEM_PROCESSOR_CAPACITY];
    for (processor, body) in thread_bodies[..thread_count].iter_mut().enumerate() {
        let thread = core::ptr::addr_of_mut!((*core::ptr::addr_of_mut!(IDLE_THREADS))[processor]);
        abi::initialize_idle_thread(&mut (*thread).0, GuestAddr(thread as u64), GuestAddr(process as u64))
            .map_err(|_| 0xc000_000du32)?;
        *body = thread as u64;
    }
    assert!(pm.publish_idle_kernel_objects(process as u64, &thread_bodies[..thread_count]));
    Ok(IdleProjection { process_body: process as u64, thread_bodies, thread_count })
}

/// Root bootstrap is serialized. No borrowed store reference may escape into provider IPC.
pub(crate) unsafe fn initialize(entry: u64, parameter: u64) -> Result<(), u32> {
    if !(&*core::ptr::addr_of!(BOOTSTRAP)).is_uninitialized() {
        return Err(0xc000_000d);
    }
    let mut seed = seed_processes(entry, parameter)?;
    publish_initial_objects(&mut seed.ps)?;
    (&mut *core::ptr::addr_of_mut!(BOOTSTRAP))
        .initialize(seed)
        .map_err(|_| 0xc000_000d)
}

pub(crate) unsafe fn take() -> PsBootstrapSeed {
    (&mut *core::ptr::addr_of_mut!(BOOTSTRAP))
        .take()
        .expect("Ps bootstrap must be initialized and transferred only once")
}

pub(crate) unsafe fn hosted_main_client_id(pi: usize) -> Option<nt_process::ClientId> {
    (&*core::ptr::addr_of!(BOOTSTRAP))
        .with_ref(|seed| {
            let &pid = seed.pids.get(pi)?;
            let &tid = seed.main_tids.get(pi)?;
            let client_id = seed.ps.process_manager().client_id(tid)?;
            (client_id.unique_process == pid).then_some(client_id)
        })
        .ok()
        .flatten()
}

/// Memory-only operation; the callback must not enter provider IPC or retain a manager borrow.
pub(crate) unsafe fn with_process_manager<R>(
    operation: impl FnOnce(&mut nt_process::ProcessManager) -> Result<R, u32>,
) -> Result<R, u32> {
    (&mut *core::ptr::addr_of_mut!(BOOTSTRAP))
        .with_mut(|seed| {
            let (pm, _) = seed.ps.managers_mut();
            operation(pm)
        })
        .map_err(|_| 0xc000_00a3u32)?
}

/// DriverEntry can open Ps objects before the canonical stores move to the live handler.
/// The bootstrap PM permits only the running, pinned System target. It cannot require
/// the live handler's process abandonment, debugger or deletion side effects. A handle to a
/// permanent symbolic link (`boot_named_objects.rs`) has none of them.
pub(crate) unsafe fn close_bootstrap_handle(
    caller: nt_process::native_handle::NativeHandleCaller,
    value: u64,
) -> Result<(), nt_process::native_handle::NativeCloseError> {
    use nt_process::native_handle::NativeCloseError;
    let closed = with_process_manager(|pm| {
        let link = pm.inspect_native_close_target(caller, value)
            .is_ok_and(|target| crate::boot_named_objects::is_permanent_link(target.object()));
        let result = if link {
            pm.close_bootstrap_permanent_handle(caller, value)
        } else {
            pm.close_bootstrap_ps_handle(caller, value)
        };
        #[cfg(feature = "mup-provider-kernel-only")]
        if let Ok(closed) = &result {
            if let nt_process::HandleObject::Process(pid) = closed.object() {
                let table = closed.table_owner();
                let removed = pm.lookup_handle(table, closed.handle()).is_none();
                crate::serial_records::print_exact_line(format_args!(
                    "[native-process-close] handle=0x{value:016x} table={table} target-pid={pid} removed={}",
                    u8::from(removed),
                ));
            }
        }
        Ok(result)
    }).map_err(NativeCloseError::Status)??;
    driver_launch::driver_registry_value_transfers::cancel_closed_handle(
        closed.table_owner(), closed.handle(),
    );
    let _ = closed.into_object();
    PM_HANDLES_CLOSED.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

/// Paired canonical stores; captured token references must never come from a replacement store.
pub(crate) unsafe fn with_security_managers<R>(
    operation: impl FnOnce(&mut nt_process::ProcessManager, &mut nt_security::TokenStore) -> Result<R, u32>,
) -> Result<R, u32> {
    (&mut *core::ptr::addr_of_mut!(BOOTSTRAP))
        .with_mut(|seed| {
            let (pm, tokens) = seed.ps.managers_mut();
            operation(pm, tokens)
        })
        .map_err(|_| 0xc000_00a3u32)?
}

#[inline(never)]
fn seed_processes(entry: u64, parameter: u64) -> Result<PsBootstrapSeed, u32> {
    let processor_count = SYSTEM_PROCESSOR_COUNT.load(Ordering::Relaxed);
    let mut ps = nt_user_host::ps_bootstrap::PsBootstrapState::try_new_with_active_processor_count(
        entry,
        parameter,
        processor_count,
    )?;
    let (pm, tokens) = ps.managers_mut();
    let system = pm
        .initial_system_identity()
        .expect("bootstrap owns initial System identity");
    let mut pids = [0; HOSTED_PROCESS_MANAGER_SEED_COUNT];
    let mut main_tids = [0; HOSTED_PROCESS_MANAGER_SEED_COUNT];

    pm.reserve_modules(64);
    pm.reserve_process_capacity(MAX_PI + 1);
    pm.reserve_thread_capacity(MAX_PI * (1 + PM_RUNTIME_THREAD_SLOTS) + 1);
    pm.reserve_debug_objects(PM_DEBUG_OBJECT_SLOTS, PM_DEBUG_EVENTS_PER_OBJECT)?;
    PM_PROC_COUNT.store(0, Ordering::Relaxed);
    PM_OBJECT_COUNT.store(0, Ordering::Relaxed);
    PM_INITIAL_SYSTEM_OBJECT_PRESENT.store(0, Ordering::Relaxed);
    PM_DYNAMIC_PROCESS_ALLOCATIONS.store(0, Ordering::Relaxed);
    PM_IDENTITY_OK.store(0, Ordering::Relaxed);
    PM_RUNNING_PROCESS_MASK.store(0, Ordering::Relaxed);
    PM_MAIN_THREADS_OK.store(0, Ordering::Relaxed);
    PM_HANDLE_CAP_BOOT.store(0, Ordering::Relaxed);
    PM_HANDLE_CAP_MAX.store(0, Ordering::Relaxed);
    PM_HANDLE_CAP_GROWTHS.store(0, Ordering::Relaxed);

    for pi in 0..HOSTED_PROCESS_MANAGER_SEED_COUNT {
        let image = hosted_process_manager_seed_image(pi).expect("bootstrap seed index is bounded");
        let parent = if pi == 0 {
            system.process_id()
        } else {
            pids[0]
        };
        // The kernel seeds these on behalf of the initial System thread (PspCreateProcess).
        let security = assign_process_object_security(pm, tokens, system.thread_id(), Some(parent))?;
        let pid = pm.create_process(image.process_name, Some(parent), None);
        pm.insert_process_security(pid, security)?;
        let token = tokens.insert(nt_security::AccessToken::system());
        assert_eq!(pm.replace_process_primary_token(pid, Some(token)), Ok(None));
        pids[pi] = pid;
    }
    for &pid in &pids {
        pm.reserve_process_threads(pid, 1 + PM_RUNTIME_THREAD_SLOTS);
        assert!(pm.set_peb_base(pid, ClientEnvironment::NATIVE.peb));
    }
    for (pi, &pid) in pids.iter().enumerate() {
        // PspCreateThread's subject is the creating (System) process.
        let security = assign_thread_object_security(pm, tokens, system.process_id())?;
        main_tids[pi] = pm.create_thread(pid, 0, 0, false)?;
        pm.insert_thread_security(main_tids[pi], security)?;
    }
    for &pid in &pids {
        pm.reserve_handles(pid, PM_HANDLE_RESERVE);
    }
    Ok(PsBootstrapSeed {
        ps,
        pids,
        main_tids,
    })
}
