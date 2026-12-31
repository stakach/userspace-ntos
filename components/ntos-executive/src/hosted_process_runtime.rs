//! Hosted-process runtime placement and SEC_IMAGE spawn helpers.
//!
//! Runtime placement is allocated when an image is admitted into the hosted-image catalog. The
//! address bands below preserve the current boot layout, but callers no longer pass image-specific
//! `HostedProcessRuntime` constants around as identity.
#![allow(clippy::all)]
use crate::*;
use alloc::vec::Vec;
use nt_hosted_runtime::{DynamicRuntimeArena, ProcessRuntimeLayout};

#[derive(Clone, Copy)]
pub(crate) struct HostedProcessRuntime {
    pub(crate) pi: usize,
    pub(crate) generation: u64,
    pub(crate) observation_role: nt_exe_image::HostedProcessRole,
    pub(crate) env_scratch_va: u64,
    pub(crate) stack_mirror_va: u64,
    pub(crate) heap_mirror_va: u64,
    pub(crate) scratch_base: u64,
    pub(crate) spawned: Option<&'static AtomicU64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostedProcessRuntimeRegistrationError {
    InvalidPi,
    DuplicatePi,
    MissingLayout,
    NotFound,
    StaleIdentity,
    MissingStartupExport,
    InsufficientResources,
    InvalidPlacement,
}

struct HostedProcessRuntimeTable {
    entries: Vec<Option<HostedProcessRuntime>>,
}

impl HostedProcessRuntimeTable {
    const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    fn reset(&mut self, slots: usize) -> bool {
        self.entries.clear();
        if self.entries.try_reserve(slots).is_err() {
            HOSTED_PROCESS_RUNTIME_ALLOCATION_FAILURES.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        while self.entries.len() < slots {
            self.entries.push(None);
        }
        true
    }

    fn register(
        &mut self,
        runtime: HostedProcessRuntime,
    ) -> Result<(), HostedProcessRuntimeRegistrationError> {
        if runtime.pi >= MAX_PI || runtime.pi >= self.entries.len() {
            return Err(HostedProcessRuntimeRegistrationError::InvalidPi);
        }
        let entry = &mut self.entries[runtime.pi];
        if entry.is_some() {
            return Err(HostedProcessRuntimeRegistrationError::DuplicatePi);
        }
        *entry = Some(runtime);
        Ok(())
    }

    fn get_by_pi(&self, pi: usize) -> Option<HostedProcessRuntime> {
        self.entries.get(pi).and_then(|entry| *entry)
    }

    fn matches_target(&self, target: nt_exe_image::SpawnTarget) -> bool {
        self.get_by_pi(target.pi)
            .is_some_and(|runtime| runtime.generation == target.generation)
    }

    fn retire_exact(
        &mut self,
        target: nt_exe_image::SpawnTarget,
    ) -> Result<HostedProcessRuntime, HostedProcessRuntimeRegistrationError> {
        let entry = self
            .entries
            .get_mut(target.pi)
            .ok_or(HostedProcessRuntimeRegistrationError::InvalidPi)?;
        let runtime = entry.ok_or(HostedProcessRuntimeRegistrationError::NotFound)?;
        if runtime.generation != target.generation {
            return Err(HostedProcessRuntimeRegistrationError::StaleIdentity);
        }
        if let Some(spawned) = runtime.spawned {
            spawned.store(0, Ordering::Release);
        }
        *entry = None;
        Ok(runtime)
    }
}

static HOSTED_PROCESS_RUNTIME_ALLOCATION_FAILURES: AtomicU64 = AtomicU64::new(0);
static mut HOSTED_PROCESS_RUNTIMES: HostedProcessRuntimeTable = HostedProcessRuntimeTable::new();

pub(crate) fn reset_hosted_process_runtimes() {
    let runtimes_ok =
        unsafe { (&mut *core::ptr::addr_of_mut!(HOSTED_PROCESS_RUNTIMES)).reset(MAX_PI) };
    let spawned_ok = reset_dynamic_spawned_signals(MAX_PI);
    if !runtimes_ok || !spawned_ok {
        panic!("hosted process runtime table allocation failed");
    }
}

pub(crate) fn register_hosted_process_runtime(
    runtime: HostedProcessRuntime,
) -> Result<(), HostedProcessRuntimeRegistrationError> {
    unsafe { (&mut *core::ptr::addr_of_mut!(HOSTED_PROCESS_RUNTIMES)).register(runtime) }
}

pub(crate) fn hosted_process_runtime_for_pi(pi: usize) -> Option<HostedProcessRuntime> {
    unsafe { (&*core::ptr::addr_of!(HOSTED_PROCESS_RUNTIMES)).get_by_pi(pi) }
}

pub(crate) fn hosted_process_runtime_matches_target(
    target: nt_exe_image::SpawnTarget,
) -> bool {
    unsafe { (&*core::ptr::addr_of!(HOSTED_PROCESS_RUNTIMES)).matches_target(target) }
}

pub(crate) fn hosted_process_runtime_target_is_unspawned(
    target: nt_exe_image::SpawnTarget,
) -> bool {
    hosted_process_runtime_for_pi(target.pi).is_some_and(|runtime| {
        runtime.generation == target.generation
            && runtime
                .spawned
                .is_some_and(|spawned| spawned.load(Ordering::Acquire) == 0)
    })
}

pub(crate) fn retire_hosted_process_runtime(
    target: nt_exe_image::SpawnTarget,
) -> Result<HostedProcessRuntime, HostedProcessRuntimeRegistrationError> {
    unsafe { (&mut *core::ptr::addr_of_mut!(HOSTED_PROCESS_RUNTIMES)).retire_exact(target) }
}

#[derive(Clone, Copy)]
struct HostedProcessAddressLayout {
    scratch_base: u64,
    env_scratch_va: u64,
    stack_mirror_va: u64,
    heap_mirror_va: u64,
}

const SMSS_ENV_SCRATCH_VA: u64 = 0x0000_0100_1074_0000;
const CSRSS_ENV_SCRATCH_VA: u64 = 0x0000_0100_1078_0000;
const HOSTED_DYNAMIC_FIRST_PI: usize = nt_executive_layout::STATIC_PROCESS_COUNT;
const HOSTED_DYNAMIC_RUNTIME_BASE: u64 = nt_executive_layout::root::DYNAMIC_RUNTIME.base;
const HOSTED_DYNAMIC_RUNTIME_STRIDE: u64 = nt_executive_layout::DYNAMIC_RUNTIME_STRIDE;
const HOSTED_DYNAMIC_RUNTIME_LIMIT: u64 = HOSTED_DYNAMIC_RUNTIME_BASE
    + (MAX_PI - HOSTED_DYNAMIC_FIRST_PI) as u64 * HOSTED_DYNAMIC_RUNTIME_STRIDE;
const HOSTED_ENV_SCRATCH_WINDOW: u64 = 0xa000;
const HOSTED_MIRROR_WINDOW: u64 = 0x20_0000;
const HOSTED_DYNAMIC_RUNTIME_ARENA: DynamicRuntimeArena = DynamicRuntimeArena {
    first_pi: HOSTED_DYNAMIC_FIRST_PI,
    max_pi: MAX_PI,
    base: HOSTED_DYNAMIC_RUNTIME_BASE,
    limit: HOSTED_DYNAMIC_RUNTIME_LIMIT,
    stride: HOSTED_DYNAMIC_RUNTIME_STRIDE,
    scratch_offset: 0,
    stack_offset: DEMAND_SCRATCH_WINDOW,
    env_offset: DEMAND_SCRATCH_WINDOW + 0x10_0000,
    heap_offset: DEMAND_SCRATCH_WINDOW + 0x20_0000,
    scratch_len: DEMAND_SCRATCH_WINDOW,
    stack_len: STACK_FRAMES * 0x1000,
    env_len: HOSTED_ENV_SCRATCH_WINDOW,
    heap_len: HOSTED_MIRROR_WINDOW,
};
const _: () = {
    assert!(HOSTED_DYNAMIC_RUNTIME_BASE >= driver_launch::FSD_EXEC_LIMIT);
    assert!(HOSTED_DYNAMIC_RUNTIME_BASE & 0x1f_ffff == 0);
    assert!(HOSTED_DYNAMIC_RUNTIME_STRIDE & 0x1f_ffff == 0);
    assert!(HOSTED_DYNAMIC_RUNTIME_LIMIT == nt_executive_layout::root::DYNAMIC_RUNTIME.end());
};

static HOSTED_DYNAMIC_SPAWNED_ALLOCATION_FAILURES: AtomicU64 = AtomicU64::new(0);
static mut HOSTED_DYNAMIC_SPAWNED: Vec<AtomicU64> = Vec::new();

fn reset_dynamic_spawned_signals(slots: usize) -> bool {
    let spawned = unsafe { &mut *core::ptr::addr_of_mut!(HOSTED_DYNAMIC_SPAWNED) };
    spawned.clear();
    if spawned.try_reserve(slots).is_err() {
        HOSTED_DYNAMIC_SPAWNED_ALLOCATION_FAILURES.fetch_add(1, Ordering::Relaxed);
        return false;
    }
    while spawned.len() < slots {
        spawned.push(AtomicU64::new(0));
    }
    for spawned in spawned.iter() {
        spawned.store(0, Ordering::Relaxed);
    }
    true
}

fn spawned_signal_for_pi(pi: usize) -> Option<&'static AtomicU64> {
    match pi {
        1 => Some(&CSRSS_SPAWNED),
        2 => Some(&WINLOGON_SPAWNED),
        3 => Some(&SERVICES_SPAWNED),
        4 => Some(&LSASS_SPAWNED),
        5 => Some(&USERINIT_SPAWNED),
        6 => Some(&EXPLORER_SPAWNED),
        HOSTED_DYNAMIC_FIRST_PI..MAX_PI => unsafe {
            (&*core::ptr::addr_of!(HOSTED_DYNAMIC_SPAWNED)).get(pi)
        },
        _ => None,
    }
}

pub(crate) fn hosted_process_runtime_store_stats() -> (usize, usize, u64, usize, usize, u64) {
    unsafe {
        let runtimes = &*core::ptr::addr_of!(HOSTED_PROCESS_RUNTIMES);
        let spawned = &*core::ptr::addr_of!(HOSTED_DYNAMIC_SPAWNED);
        (
            runtimes.entries.len(),
            runtimes.entries.capacity(),
            HOSTED_PROCESS_RUNTIME_ALLOCATION_FAILURES.load(Ordering::Relaxed),
            spawned.len(),
            spawned.capacity(),
            HOSTED_DYNAMIC_SPAWNED_ALLOCATION_FAILURES.load(Ordering::Relaxed),
        )
    }
}

fn core_service_layout(pi: usize) -> Option<HostedProcessAddressLayout> {
    if !(2..=4).contains(&pi) {
        return None;
    }
    let service_index = (pi - 2) as u64;
    let stack_mirror_va = match pi {
        2 => WINLOGON_STACK_MIRROR_VA,
        3 => SERVICES_STACK_MIRROR_VA,
        4 => LSASS_STACK_MIRROR_VA,
        _ => return None,
    };
    let env_scratch_va = match pi {
        2 => WINLOGON_MAIN_TEB_MIRROR_VA,
        3 => SERVICES_ENV_SCRATCH_VA,
        4 => LSASS_ENV_SCRATCH_VA,
        _ => return None,
    };
    let heap_mirror_va = WINLOGON_HEAP_MIRROR_VA + service_index * 0x40_0000;
    Some(HostedProcessAddressLayout {
        scratch_base: SMSS_SCRATCH_BASE + pi as u64 * DEMAND_SCRATCH_WINDOW,
        env_scratch_va,
        stack_mirror_va,
        heap_mirror_va,
    })
}

fn shell_layout(pi: usize) -> Option<HostedProcessAddressLayout> {
    let stack_mirror_va = match pi {
        5 => USERINIT_STACK_MIRROR_VA,
        6 => EXPLORER_STACK_MIRROR_VA,
        _ => return None,
    };
    let scratch_base = match pi {
        5 => USERINIT_SCRATCH_BASE,
        6 => EXPLORER_SCRATCH_BASE,
        _ => return None,
    };
    Some(HostedProcessAddressLayout {
        scratch_base,
        env_scratch_va: stack_mirror_va + 0x10_0000,
        stack_mirror_va,
        heap_mirror_va: stack_mirror_va + 0x20_0000,
    })
}

fn dynamic_layout(pi: usize) -> Option<HostedProcessAddressLayout> {
    let layout = HOSTED_DYNAMIC_RUNTIME_ARENA.layout_for_pi(pi).ok()?;
    Some(address_layout_from_runtime_layout(layout))
}

fn address_layout_from_runtime_layout(layout: ProcessRuntimeLayout) -> HostedProcessAddressLayout {
    HostedProcessAddressLayout {
        scratch_base: layout.scratch_base,
        env_scratch_va: layout.env_scratch_va,
        stack_mirror_va: layout.stack_mirror_va,
        heap_mirror_va: layout.heap_mirror_va,
    }
}

fn address_layout_for_image(
    image: nt_exe_image::HostedProcessImageRef<'_>,
) -> Option<HostedProcessAddressLayout> {
    match image.role {
        nt_exe_image::HostedProcessRole::NativeApplication
        | nt_exe_image::HostedProcessRole::Application => dynamic_layout(image.pi),
        nt_exe_image::HostedProcessRole::NativeSession if image.pi == 0 => {
            Some(HostedProcessAddressLayout {
                scratch_base: SMSS_SCRATCH_BASE,
                env_scratch_va: SMSS_ENV_SCRATCH_VA,
                stack_mirror_va: SMSS_STACK_MIRROR_VA,
                heap_mirror_va: SMSS_HEAP_MIRROR_VA,
            })
        }
        nt_exe_image::HostedProcessRole::Win32Subsystem if image.pi == 1 => {
            Some(HostedProcessAddressLayout {
                scratch_base: CSRSS_SCRATCH_BASE,
                env_scratch_va: CSRSS_ENV_SCRATCH_VA,
                stack_mirror_va: CSRSS_STACK_MIRROR_VA,
                heap_mirror_va: CSRSS_HEAP_MIRROR_VA,
            })
        }
        nt_exe_image::HostedProcessRole::InteractiveLogon
        | nt_exe_image::HostedProcessRole::ServiceControlManager
        | nt_exe_image::HostedProcessRole::LocalSecurityAuthority
        | nt_exe_image::HostedProcessRole::NonInteractiveService => {
            core_service_layout(image.pi).or_else(|| dynamic_layout(image.pi))
        }
        nt_exe_image::HostedProcessRole::InteractiveShellBootstrap
        | nt_exe_image::HostedProcessRole::InteractiveShell => {
            shell_layout(image.pi).or_else(|| dynamic_layout(image.pi))
        }
        nt_exe_image::HostedProcessRole::NativeSession
        | nt_exe_image::HostedProcessRole::Win32Subsystem => None,
    }
}

fn runtime_for_image(
    image: nt_exe_image::HostedProcessImageRef<'_>,
) -> Result<HostedProcessRuntime, HostedProcessRuntimeRegistrationError> {
    if image.pi >= MAX_PI {
        return Err(HostedProcessRuntimeRegistrationError::InvalidPi);
    }
    let layout = address_layout_for_image(image)
        .ok_or(HostedProcessRuntimeRegistrationError::MissingLayout)?;
    let spawned = spawned_signal_for_pi(image.pi);
    Ok(HostedProcessRuntime {
        pi: image.pi,
        generation: image.generation,
        observation_role: image.observation_role(),
        env_scratch_va: layout.env_scratch_va,
        stack_mirror_va: layout.stack_mirror_va,
        heap_mirror_va: layout.heap_mirror_va,
        scratch_base: layout.scratch_base,
        spawned,
    })
}

pub(crate) fn register_hosted_process_runtime_for_image(
    image: nt_exe_image::HostedProcessImageRef<'_>,
) -> Result<(), HostedProcessRuntimeRegistrationError> {
    register_hosted_process_runtime(runtime_for_image(image)?)
}

pub(crate) fn hosted_process_runtime_for_exact(
    pi: usize,
    generation: u64,
) -> Option<HostedProcessRuntime> {
    hosted_process_runtime_for_pi(pi).filter(|runtime| runtime.generation == generation)
}

pub(crate) fn hosted_main_stack_mirror_for_pi(pi: usize) -> Option<u64> {
    hosted_process_runtime_for_pi(pi).map(|runtime| runtime.stack_mirror_va)
}

pub(crate) fn hosted_env_scratch_base_for_pi(pi: usize) -> Option<u64> {
    hosted_process_runtime_for_pi(pi).map(|runtime| runtime.env_scratch_va)
}

pub(crate) fn hosted_peb_mirror_for_pi(pi: usize) -> Option<u64> {
    hosted_env_scratch_base_for_pi(pi).map(|env_scratch| {
        if env_scratch == 0 { 0 } else { env_scratch + 0x1000 }
    })
}

pub(crate) fn hosted_heap_mirror_for_pi(pi: usize) -> Option<u64> {
    hosted_process_runtime_for_pi(pi).map(|runtime| runtime.heap_mirror_va)
}

pub(crate) unsafe fn spawn_hosted_sec_image_for_image(
    image: nt_exe_image::HostedProcessImageRef<'_>,
    lifetime: nt_memory_manager::MemoryLifetime,
    pe: &nt_pe_loader::PeFile,
    layout: nt_exe_image::ProcessImageLayout,
    fault_ep_c: u64,
    ntdll: Option<(u64, &nt_pe_loader::PeFile)>,
    setup_env: bool,
    start_immediately: bool,
    client_process_id: u64,
    client_thread_id: u64,
    initial_priority: u8,
) -> Result<img_spawn::SecImageSpawn, HostedProcessRuntimeRegistrationError> {
    let runtime = hosted_process_runtime_for_pi(image.pi)
        .ok_or(HostedProcessRuntimeRegistrationError::NotFound)?;
    if runtime.generation != image.generation {
        return Err(HostedProcessRuntimeRegistrationError::StaleIdentity);
    }
    spawn_sec_image(
        image.pi as u64,
        image.generation,
        lifetime,
        pe,
        layout,
        fault_ep_c,
        ntdll,
        setup_env,
        ClientEnvironment::for_image(pe.headers()),
        u64::from(initial_priority),
        runtime.env_scratch_va,
        runtime.stack_mirror_va,
        runtime.heap_mirror_va,
        client_process_id,
        client_thread_id,
        image.nt_image_path,
        image.command_line,
        start_immediately,
    )
    .map_err(|error| match error {
        img_spawn::SecImageSpawnError::Startup =>
            HostedProcessRuntimeRegistrationError::MissingStartupExport,
        img_spawn::SecImageSpawnError::PlacementAllocation =>
            HostedProcessRuntimeRegistrationError::InsufficientResources,
        img_spawn::SecImageSpawnError::InvalidPlacement =>
            HostedProcessRuntimeRegistrationError::InvalidPlacement,
    })
}

pub(crate) fn hosted_scratch_base_for_pi(pi: usize) -> Option<u64> {
    hosted_process_runtime_for_pi(pi).map(|runtime| runtime.scratch_base)
}

pub(crate) fn hosted_process_pi_is_live(pi: usize) -> bool {
    match hosted_process_runtime_for_pi(pi) {
        Some(runtime) => runtime
            .spawned
            .map(|spawned| spawned.load(Ordering::Relaxed) == 1)
            .unwrap_or(pi == 0),
        None => false,
    }
}
