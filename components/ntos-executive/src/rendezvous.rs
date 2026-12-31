//! Hosted-thread spawn helpers.
#![allow(clippy::all)]
use crate::*;

/// Spawn a generic worker with the stack ownership selected at syscall admission.
pub(crate) unsafe fn spawn_tp_worker_thread(
    handler: &mut ExecNtHandler,
    pi: usize,
    worker_slot: usize,
    pml4: u64,
    start: nt_thread_start::Amd64ThreadContext,
    initial_context: &nt_thread_start::amd64_context::InitialAmd64Context,
    stack_origin: ThreadStackOrigin,
    cid_proc: u64,
    cid_thread: u64,
    main_fault_ep: u64,
) -> HostedThreadSpawnResult {
    if pi >= MAX_PI || worker_slot >= TP_WORKER_SLOT_COUNT {
        return Err(HostedThreadSpawnFailure::Unstarted);
    }
    if img_spawn::OUR_LDR_INITIALIZE_THUNK_RVA.load(Ordering::Relaxed) == 0 {
        return Err(HostedThreadSpawnFailure::Unstarted);
    }
    spawn_slot_thread(
        handler,
        &RemoteThreadSpawn {
            target_pi: pi,
            slot: worker_slot,
            pml4,
            start,
            initial_context,
            stack_origin,
            cid_proc,
            cid_thread,
            fault_ep: ThreadFaultEndpoint::Badged {
                source: main_fault_ep,
                badge: tp_worker_badge(pi, worker_slot),
            },
            use_loader: true,
            native: true,
        },
    )
}

/// Everything the general cross-VSpace thread spawn needs. See [`spawn_slot_thread`].
#[derive(Clone, Copy)]
pub(crate) struct RemoteThreadSpawn<'a> {
    /// Hosted-process index the new thread BELONGS TO (selects its executive-side mirror/scratch).
    pub target_pi: usize,
    /// Which bounded per-process thread window to build it in.
    pub slot: usize,
    /// The TARGET's VSpace (PML4) cap — the address space the stack/TEB/IPC/trampoline land in.
    pub pml4: u64,
    /// Caller-supplied start context: `rip` = the start routine, `rcx` = its parameter.
    pub start: nt_thread_start::Amd64ThreadContext,
    pub initial_context: &'a nt_thread_start::amd64_context::InitialAmd64Context,
    pub stack_origin: ThreadStackOrigin,
    /// The `ClientId` stamped into the new thread's TEB.
    pub cid_proc: u64,
    pub cid_thread: u64,
    /// Borrowed endpoint source, copied as-is or badged directly into the thread's CNode.
    pub fault_ep: ThreadFaultEndpoint,
    /// Enter `LdrInitializeThunk` first (a real hosted process) or the start routine directly.
    pub use_loader: bool,
    /// NATIVE seL4-Call transport (our ntdll). Hosted threads still get rust-micro's hybrid
    /// hosted-syscalls flag; this tells the executive-side spawn which ntdll entry path to use.
    pub native: bool,
}

/// ★ THE GENERAL CROSS-VSPACE THREAD SPAWN — `PspCreateThread`'s mechanism half.
///
/// Build a REAL hosted Windows thread inside an **arbitrary target process's address space**: its
/// own stack, its own TEB (→ GS base, `ClientId`, the process's shared PEB pointer, an
/// ACTIVATION_CONTEXT_STACK), its own IPC buffer and entry trampoline — all mapped in `pml4`, the
/// TARGET's VSpace — starting at a **caller-supplied entry point with a caller-supplied
/// parameter**. Nothing here is specific to the caller: `target_pi` names the process the thread
/// belongs to (selecting its executive-side mirror/scratch windows) and `pml4` its address space,
/// so `RtlCreateUserThread(ProcessHandle != NtCurrentProcess)` — `DbgUiIssueRemoteBreakin`'s
/// break-in thread, `CreateRemoteThread`, an injected worker — lands correctly.
///
/// `slot` picks one of the bounded per-process thread windows (`TP_WORKER_SLOT_COUNT` of them,
/// shared with the ntdll thread-pool workers: they are the same resource — a process's Nth extra
/// thread). `use_loader` routes the new thread through `LdrInitializeThunk` first, which is what a
/// real hosted process needs (TLS + `DLL_THREAD_ATTACH` before the start routine runs); `false`
/// enters the start routine directly, for a target with no ntdll mapped. `fault_ep` is the endpoint
/// the thread's faults and syscalls are delivered to (the badged main service EP for a live
/// process; a private endpoint when the caller services the thread itself).
pub(crate) unsafe fn spawn_slot_thread(
    handler: &mut ExecNtHandler,
    spawn: &RemoteThreadSpawn,
) -> HostedThreadSpawnResult {
    let RemoteThreadSpawn {
        target_pi,
        slot,
        pml4,
        start,
        initial_context,
        stack_origin,
        cid_proc,
        cid_thread,
        fault_ep,
        use_loader,
        native,
    } = *spawn;
    if target_pi >= MAX_PI || slot >= TP_WORKER_SLOT_COUNT || pml4 == 0 || !fault_ep.is_valid() {
        return Err(HostedThreadSpawnFailure::Unstarted);
    }
    let window = ThreadWindow::new(ClientEnvironment::of_process(target_pi).thread_windows, slot);
    let Some(peb_va) = handler
        .pm_pid_for_pi(target_pi)
        .and_then(|pid| handler.pm.peb_base(pid))
    else {
        return Err(HostedThreadSpawnFailure::Unstarted);
    };
    let (loader_va, nt_continue_va) = if use_loader {
        let loader_rva = img_spawn::OUR_LDR_INITIALIZE_THUNK_RVA.load(Ordering::Relaxed);
        let continue_rva = img_spawn::OUR_NT_CONTINUE_RVA.load(Ordering::Relaxed);
        if loader_rva == 0 || continue_rva == 0 {
            return Err(HostedThreadSpawnFailure::Unstarted);
        }
        (Some(NTDLL_BASE + loader_rva), Some(NTDLL_BASE + continue_rva))
    } else {
        (None, None)
    };
    let user_context = if use_loader || matches!(stack_origin, ThreadStackOrigin::Caller(_)) {
        let initial_teb = match stack_origin {
            ThreadStackOrigin::Caller(initial_teb) => initial_teb,
            ThreadStackOrigin::ConstructorStack => {
                if start.rsp != window.context_rsp() {
                    return Err(HostedThreadSpawnFailure::Unstarted);
                }
                nt_thread_start::InitialTeb64 {
                    stack_base: window.stack_top(),
                    stack_limit: window.stack_base(),
                    allocated_stack_base: window.stack_base(),
                }
            }
        };
        Some(HostedUserThreadContext {
            loader_va,
            nt_continue_va,
            initial_context,
            start,
            initial_teb,
            stack_origin,
        })
    } else {
        None
    };
    spawn_hosted_thread(
        handler,
        &HostedThread {
            pml4,
            client_pi: target_pi as u64,
            entry_rip: start.rip,
            arg0: start.rcx,
            arg1: start.rdx,
            user_context,
            scr: tp_worker_env_scratch_va(target_pi, slot),
            teb_va: window.teb(),
            stack_base: window.stack_base(),
            stack_frames: TP_WORKER_STACK_FRAMES,
            ipcbuf_va: window.ipc_buffer(),
            tramp_va: window.start_code(),
            peb_va,
            stack_mirror_va: tp_worker_stack_mirror_va(target_pi, slot),
            fault_ep,
            cid_proc,
            cid_thread,
            native,
            diag: false,
        },
    )
}
