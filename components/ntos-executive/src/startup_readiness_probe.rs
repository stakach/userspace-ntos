//! Finite, read-only thread evidence for startup service readiness.
//! Each sample requires a unique committed execution role and a live thread binding.

use crate::*;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_user_host::object_wait::diagnostic::{
    classify_wait_target, CurrentWaitTarget, ObjectWaitTargetStamp, WaitTargetClassification,
};
use nt_user_host::startup_thread_sample::{exact_extra_sample, StartupThreadSampleRoster};

const INTERVAL_100NS: u64 = 10 * 10_000_000;
const SAMPLES_PER_ROLE: u64 = 60;
const ROLES: [(nt_exe_image::HostedProcessRole, &[u8]); 5] = [
    (nt_exe_image::HostedProcessRole::InteractiveLogon, b"winlogon"),
    (nt_exe_image::HostedProcessRole::InteractiveShellBootstrap, b"userinit"),
    (nt_exe_image::HostedProcessRole::ServiceControlManager, b"services"),
    (nt_exe_image::HostedProcessRole::LocalSecurityAuthority, b"lsass"),
    (nt_exe_image::HostedProcessRole::NativeSession, b"smss"),
];

const WINLOGON_WORKER_SLOT: usize = ROLES.len();

static NEXT_SAMPLE: AtomicU64 = AtomicU64::new(0);
static IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static mut ROSTER: Option<StartupThreadSampleRoster<HostedThreadRole, { WINLOGON_WORKER_SLOT + 1 }>> = None;

struct InFlight;
impl Drop for InFlight {
    fn drop(&mut self) { IN_FLIGHT.store(false, Ordering::Release); }
}

pub(crate) fn maybe_sample(now_100ns: u64) {
    if IN_FLIGHT.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let _in_flight = InFlight;
    let due = NEXT_SAMPLE.load(Ordering::Acquire);
    if now_100ns < due { return; }
    if NEXT_SAMPLE.compare_exchange(due, now_100ns.saturating_add(INTERVAL_100NS),
        Ordering::AcqRel, Ordering::Acquire).is_err() { return; }
    unsafe {
        for (index, (role, label)) in ROLES.into_iter().enumerate() {
            sample_role(index, role, label, now_100ns);
        }
        sample_winlogon_worker(now_100ns);
    }
}

unsafe fn sample_role(
    index: usize, role: nt_exe_image::HostedProcessRole, label: &[u8], now: u64,
) {
    let Ok(handler_ptr) = service_sec_image::registry_live_handler_pointer() else { return; };
    let ((target, process), binding, lifetime, object_wait, event_state) = {
        let handler = &*handler_ptr;
        let Some((target, process)) = handler.unique_live_execution_target(role)
            else { return; };
        let Some((binding, lifetime)) = handler.hosted_main_thread_sample_owner(target.pi)
            else { return; };
        if binding.process != process { return; }
        let object_wait = object_wait::object_waiter_oldest_unselected_exact_for_thread(
            target.pi, process, binding.tid, now,
        );
        ((target, process), binding, lifetime, object_wait, handler.lsa_rpc_server_active_state())
    };
    let ordinal = {
        let roster = &mut *core::ptr::addr_of_mut!(ROSTER);
        if roster.is_none() {
            *roster = StartupThreadSampleRoster::new(INTERVAL_100NS, SAMPLES_PER_ROLE);
        }
        let Some(ordinal) = roster.as_mut().and_then(|roster|
            roster.claim(index, Some(binding), Some(lifetime), now)) else { return; };
        ordinal
    };

    // The register/debug reads use the executive IPC buffer; restore the received message.
    let _message = ipc_message::SavedMessageBuffer::capture();
    let mut regs = [0u64; 20];
    let valid = win32k_glue::tcb_read_regs20_checked(binding.tcb, &mut regs);
    let handler = &*handler_ptr;
    if handler.unique_live_execution_target(role) != Some((target, process))
        || handler.hosted_main_thread_sample_owner(target.pi) != Some((binding, lifetime))
    { return; }
    // The register read can yield to native work. A copied slot number or wait
    // sequence is not enough to observe a later occupant of the waiter table.
    let exact_wait = object_wait.and_then(|(identity, record, age)| {
        object_wait::object_waiter_exact_unselected_for_thread(
            identity, target.pi, process, binding.tid, record.sequence,
        ).map(|current| (current, age))
    });

    let process_generation = match binding.process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    print_str(b"[startup-readiness-sample] role="); print_str(label);
    print_str(b" n/t-ms/pi/pid/pgen/tid/tgen/tcb/wait-seq/object/age-ms/event-present/event-signaled/event-ever-set/srm-connected/regs-valid=");
    for (position, value) in [
        ordinal, now / 10_000, target.pi as u64, u64::from(binding.process.pid),
        process_generation, binding.tid, lifetime.generation(), binding.tcb,
        exact_wait.map_or(0, |(record, _)| record.sequence),
        exact_wait.map_or(0, |(record, _)| record.objects[0].raw()),
        exact_wait.map_or(0, |(_, age)| age / 10_000),
        u64::from(event_state.is_some()), u64::from(event_state.unwrap_or(false)),
        LSA_RPC_SERVER_ACTIVE_SIGNALLED.load(Ordering::Relaxed),
        LSASS_SRM_CONNECTED.load(Ordering::Relaxed), u64::from(valid),
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_u64(value);
    }
    if valid {
        print_str(b" rip=0x"); print_hex_u64(regs[0]);
        print_str(b" rsp=0x"); print_hex_u64(regs[1]);
    }
    print_str(b"\n");
    if matches!(role, nt_exe_image::HostedProcessRole::InteractiveLogon) {
        if let Some((record, age)) = exact_wait {
            print_exact_wait_target(handler, process_generation, lifetime.generation(), record, age);
        }
        if valid {
            sample_winlogon_loader_lock(handler_ptr, target, process, binding, lifetime, ordinal);
            sample_winlogon_code_context(handler_ptr, target, process, binding, lifetime,
                ordinal, &regs, b"main");
        }
    }
    if matches!(role, nt_exe_image::HostedProcessRole::InteractiveLogon
        | nt_exe_image::HostedProcessRole::InteractiveShellBootstrap)
    {
        service_sec_image::sample_initial_component_wait(handler, target, binding, Some(lifetime),
            ordinal, label);
    }
    if matches!(role, nt_exe_image::HostedProcessRole::InteractiveLogon) {
        service_sec_image::sample_precommit_initial_wait(handler, binding, ordinal);
    }
    win32k_glue::trace_hosted_tcb_debug_state(b"startup-readiness-sample", binding.tcb, 0);
}

/// A small, finite view of the process's own loader critical section. The lock
/// pointer comes from that process's PEB, never from a remembered ntdll address.
/// A client-memory copy can yield, so no copied field is printed after an owner
/// change. These observations neither acquire the lock nor wake its waiters.
unsafe fn sample_winlogon_loader_lock(
    handler_ptr: *mut ExecNtHandler,
    target: nt_exe_image::SpawnTarget,
    process: nt_user_host::process_identity::ProcessIdentity,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    lifetime: nt_process::ThreadLifetime,
    ordinal: u64,
) {
    const SAMPLE_WINDOW: core::ops::RangeInclusive<u64> = 12..=24;
    let handler = &*handler_ptr;
    let exact_owner = |handler: &ExecNtHandler| {
        let current = handler.hosted_main_thread_sample_owner(target.pi);
        handler.unique_live_execution_target(nt_exe_image::HostedProcessRole::InteractiveLogon)
            == Some((target, process))
            && exact_extra_sample(
                ordinal, SAMPLE_WINDOW, binding, lifetime,
                current.map(|(binding, _)| binding),
                current.map(|(_, lifetime)| lifetime),
            )
    };
    if !exact_owner(handler) { return; }
    let Some(runtime) = hosted_process_runtime::hosted_process_runtime_for_exact(
        target.pi, target.generation,
    ) else { return; };
    if runtime.scratch_base == 0 { return; }
    let peb = handler.pm.query_process_basic(process.pid, u64::MAX)
        .ok().map(|basic| basic.peb_base_address).filter(|peb| *peb != 0);
    let lock = peb.and_then(|peb| peb.checked_add(0x110)).and_then(|address| {
        fault_stack_diagnostics::read_fault_stack_word(
            handler, target.pi, Some(process), address, 0, runtime.scratch_base,
        )
    }).filter(|lock| *lock >= 0x1_0000 && *lock < 0x0000_8000_0000_0000 && *lock & 7 == 0);
    let read_lock = |offset| lock.and_then(|lock| lock.checked_add(offset)).and_then(|address| {
        fault_stack_diagnostics::read_fault_stack_word(
            handler, target.pi, Some(process), address, 0, runtime.scratch_base,
        )
    });
    let counts = read_lock(0x8);
    let owner = read_lock(0x10);
    let semaphore = read_lock(0x18);
    if !exact_owner(&*handler_ptr)
        || hosted_process_runtime::hosted_process_runtime_for_exact(
            target.pi, target.generation,
        ).is_none_or(|current| current.scratch_base != runtime.scratch_base)
    { return; }

    print_str(b"[winlogon-loader-lock] sample/pi/pid/pgen/tid/tgen/tcb/peb/lock/read-mask/lock-count-bits/recursion-bits/owner/semaphore/owner-is-main=");
    let mask = u64::from(peb.is_some()) | (u64::from(lock.is_some()) << 1)
        | (u64::from(counts.is_some()) << 2) | (u64::from(owner.is_some()) << 3)
        | (u64::from(semaphore.is_some()) << 4);
    let generation = match process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    for (position, value) in [
        ordinal, target.pi as u64, u64::from(process.pid), generation,
        binding.tid, lifetime.generation(), binding.tcb, peb.unwrap_or(0),
        lock.unwrap_or(0), mask,
        counts.map_or(0, |words| words as u32 as u64),
        counts.map_or(0, |words| (words >> 32) as u32 as u64),
        owner.unwrap_or(0), semaphore.unwrap_or(0),
        u64::from(owner == Some(binding.tid)),
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b"\n");
}

/// TCB register sampling can report a blocked syscall's saved resume IP minus
/// two bytes, so this is a *reported* RIP, not necessarily an instruction
/// boundary. Copy neighboring client code and the top stack word under the
/// exact process generation to distinguish that transport artifact from the
/// bytes staged in ntdll. The probe has no execution or Reply authority.
unsafe fn sample_winlogon_code_context(
    handler_ptr: *mut ExecNtHandler,
    target: nt_exe_image::SpawnTarget,
    process: nt_user_host::process_identity::ProcessIdentity,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    lifetime: nt_process::ThreadLifetime,
    ordinal: u64,
    regs: &[u64; 20],
    label: &[u8],
) {
    let window = if binding.role == HostedThreadRole::Main { 12..=24 } else { 4..=16 };
    let handler = &*handler_ptr;
    let exact_owner = |handler: &ExecNtHandler| {
        let current = if binding.role == HostedThreadRole::Main {
            handler.hosted_main_thread_sample_owner(target.pi)
        } else {
            handler.hosted_role_thread_sample_owner(target.pi, binding.role)
        };
        handler.unique_live_execution_target(nt_exe_image::HostedProcessRole::InteractiveLogon)
            == Some((target, process))
            && exact_extra_sample(
                ordinal, window.clone(), binding, lifetime,
                current.map(|(binding, _)| binding),
                current.map(|(_, lifetime)| lifetime),
            )
    };
    if !exact_owner(handler) { return; }
    let Some(runtime) = hosted_process_runtime::hosted_process_runtime_for_exact(
        target.pi, target.generation,
    ) else { return; };
    if runtime.scratch_base == 0 { return; }
    let caller = fault_stack_diagnostics::read_fault_stack_word(
        handler, target.pi, Some(process), regs[1], 0, runtime.scratch_base,
    );
    let code_base = regs[0].checked_sub(8).filter(|base| {
        *base >= 0x1_0000 && base.checked_add(16).is_some_and(|end| end < 0x0000_8000_0000_0000)
    });
    let mut code = [0u8; 16];
    let code_read = code_base.is_some_and(|base| {
        img_spawn::client_copyin_process_mapped_for(
            target.pi as u64, process, base, &mut code, runtime.scratch_base,
        )
    });
    if !exact_owner(&*handler_ptr)
        || hosted_process_runtime::hosted_process_runtime_for_exact(
            target.pi, target.generation,
        ).is_none_or(|current| current.scratch_base != runtime.scratch_base)
    { return; }
    let mut first = [0u8; 8];
    first.copy_from_slice(&code[..8]);
    let mut second = [0u8; 8];
    second.copy_from_slice(&code[8..]);
    let process_generation = match process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    print_str(b"[winlogon-code-context] role="); print_str(label);
    print_str(b" sample/pi/pid/pgen/tid/tgen/badge/tcb/caller-read/code-read/service-parked=");
    for (position, value) in [
        ordinal, target.pi as u64, u64::from(process.pid), process_generation, binding.tid,
        lifetime.generation(), binding.badge, binding.tcb,
        u64::from(caller.is_some()), u64::from(code_read),
        u64::from(thread_wait_state_badge_parked(binding.badge)),
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b" reported-rip=0x"); print_hex_u64(regs[0]);
    print_str(b" rsp=0x"); print_hex_u64(regs[1]);
    print_str(b" rcx=0x"); print_hex_u64(regs[5]);
    print_str(b" rax=0x"); print_hex_u64(regs[3]);
    print_str(b" caller-word=0x"); print_hex_u64(caller.unwrap_or(0));
    print_str(b" code-base=0x"); print_hex_u64(code_base.unwrap_or(0));
    print_str(b" code-qwords-le=0x"); print_hex_u64(u64::from_le_bytes(first));
    print_str(b"/0x"); print_hex_u64(u64::from_le_bytes(second));
    if let Some(site) = thread_wait_state_badge_park_site(binding.badge) {
        print_str(b" first-park-site="); print_str(site.file().as_bytes());
        print_str(b":"); print_u64(u64::from(site.line()));
    }
    print_str(b"\n");
}

/// Sample the published GUI status worker, whose signal releases winlogon's
/// startup wait. The worker is selected by its runtime role, never by a TID.
unsafe fn sample_winlogon_worker(now: u64) {
    const ROLE: HostedThreadRole = HostedThreadRole::WinlogonWorker { slot: 1 };

    let Ok(handler_ptr) = service_sec_image::registry_live_handler_pointer() else { return; };
    let ((target, process), binding, lifetime, object_wait) = {
        let handler = &*handler_ptr;
        let Some((target, process)) = handler.unique_live_execution_target(
            nt_exe_image::HostedProcessRole::InteractiveLogon,
        ) else { return; };
        let Some((binding, lifetime)) = handler.hosted_role_thread_sample_owner(target.pi, ROLE)
            else { return; };
        if binding.process != process { return; }
        let object_wait = object_wait::object_waiter_oldest_unselected_exact_for_thread(
            target.pi, process, binding.tid, now,
        );
        ((target, process), binding, lifetime, object_wait)
    };
    let ordinal = {
        let roster = &mut *core::ptr::addr_of_mut!(ROSTER);
        if roster.is_none() {
            *roster = StartupThreadSampleRoster::new(INTERVAL_100NS, SAMPLES_PER_ROLE);
        }
        let Some(ordinal) = roster.as_mut().and_then(|roster| roster.claim_for_role(
            WINLOGON_WORKER_SLOT, ROLE, Some(binding), Some(lifetime), now,
        )) else { return; };
        ordinal
    };

    // Reading registers uses the executive IPC buffer and can run native work.
    let _message = ipc_message::SavedMessageBuffer::capture();
    let mut regs = [0u64; 20];
    let valid = win32k_glue::tcb_read_regs20_checked(binding.tcb, &mut regs);
    let handler = &*handler_ptr;
    if handler.unique_live_execution_target(nt_exe_image::HostedProcessRole::InteractiveLogon)
        != Some((target, process))
        || handler.hosted_role_thread_sample_owner(target.pi, ROLE) != Some((binding, lifetime))
    { return; }
    let exact_wait = object_wait.and_then(|(identity, record, age)| {
        object_wait::object_waiter_exact_unselected_for_thread(
            identity, target.pi, process, binding.tid, record.sequence,
        ).map(|current| (current, age))
    });
    let process_generation = match process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    print_str(b"[startup-worker-sample] role=winlogon-worker/1 n/t-ms/pi/pid/pgen/tid/tgen/badge/tcb/wait-seq/object/age-ms/parked/regs-valid=");
    for (position, value) in [
        ordinal, now / 10_000, target.pi as u64, u64::from(process.pid),
        process_generation, binding.tid, lifetime.generation(), binding.badge, binding.tcb,
        exact_wait.map_or(0, |(record, _)| record.sequence),
        exact_wait.map_or(0, |(record, _)| record.objects[0].raw()),
        exact_wait.map_or(0, |(_, age)| age / 10_000),
        u64::from(thread_wait_state_badge_parked(binding.badge)), u64::from(valid),
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_u64(value);
    }
    if valid {
        print_str(b" rip=0x"); print_hex_u64(regs[0]);
        print_str(b" rsp=0x"); print_hex_u64(regs[1]);
        print_str(b" rax=0x"); print_hex_u64(regs[3]);
    }
    if let Some(site) = thread_wait_state_badge_park_site(binding.badge) {
        print_str(b" first-park-site="); print_str(site.file().as_bytes());
        print_str(b":"); print_u64(u64::from(site.line()));
    }
    print_str(b"\n");
    if let Some((record, age)) = exact_wait {
        print_exact_wait_target(handler, process_generation, lifetime.generation(), record, age);
    }
    if valid {
        sample_winlogon_code_context(handler_ptr, target, process, binding, lifetime,
            ordinal, &regs, b"worker/1");
    }
    win32k_glue::trace_hosted_tcb_debug_state(b"startup-worker-sample", binding.tcb, 0);
}

/// One finite role-validated sample of the exact, still-unselected wait owner.
/// The namespace and Event registry are read only after the captured generation
/// is compared with the live slot. A reused slot can never supply target state.
fn print_exact_wait_target(
    handler: &ExecNtHandler,
    process_generation: u64,
    thread_generation: u64,
    record: object_wait::ObjectWaiterRecord,
    age_100ns: u64,
) {
    if record.count == 0 { return; }
    let object = record.objects[0];
    let (deadline_domain, deadline_value) = match record.deadline {
        nt_delay_execution::Deadline::Infinite => (0, 0),
        nt_delay_execution::Deadline::Relative { monotonic_100ns } => (1, monotonic_100ns),
        nt_delay_execution::Deadline::Absolute { system_time_100ns } => (2, system_time_100ns),
    };
    print_str(b"[startup-wait-target] pi/pid/pgen/tid/tgen/seq/age-ms/raw/count/all/alert/deadline-domain/value/captured-ns=");
    for (position, value) in [
        record.pi as u64, u64::from(record.caller.process().pid), process_generation,
        record.tid, thread_generation, record.sequence, age_100ns / 10_000,
        object.raw(), u64::from(record.count), u64::from(record.wait_all),
        u64::from(record.alertable), deadline_domain, deadline_value,
        record.namespace_identities[0],
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b" object-kind=");
    print_str(object.describe());
    if object.kind() != WaitObject::KIND_DISPATCHER {
        print_str(b" namespace=not-dispatcher\n");
        return;
    }
    let index = object.id() as usize;
    let captured = ObjectWaitTargetStamp {
        object_raw: object.raw(),
        namespace_identity: record.namespace_identities[0],
    };
    let current = handler.obj_ns.get(index).filter(|entry| entry.is_live()).map(|entry| {
        let exact = entry.identity == captured.namespace_identity;
        CurrentWaitTarget {
            object_raw: object.raw(),
            namespace_identity: entry.identity,
            kind: entry.kind,
            ready_for_waiter: exact && handler.wait_object_ready_for(object, record.tid),
            retained_wait_references: entry.wait_references,
        }
    });
    match classify_wait_target(captured, current) {
        WaitTargetClassification::Unavailable => print_str(b" namespace=unavailable"),
        WaitTargetClassification::ChangedIdentity { captured, current } => {
            print_str(b" namespace=changed captured/current=");
            print_u64(captured); print_str(b"/"); print_u64(current);
        }
        WaitTargetClassification::Current(current) => {
            print_str(b" namespace=current identity/kind/ready/wait-refs/unselected=");
            for (position, value) in [
                current.namespace_identity, u64::from(current.kind),
                u64::from(current.ready_for_waiter),
                u64::from(current.retained_wait_references), 1,
            ].into_iter().enumerate() {
                if position != 0 { print_str(b"/"); }
                print_u64(value);
            }
            let entry = &handler.obj_ns[index];
            print_str(b" name=\"");
            exec_handler::print_sanitized_ascii(entry.name(), 48);
            print_str(b"\" path=\"");
            let mut path = [0u8; 192];
            let length = handler.query_object_namespace_path(index, &mut path);
            exec_handler::print_sanitized_ascii(&path[..length], path.len());
            print_str(b"\"");
            if let Some((kind, signaled, sequence)) = handler.events.query_with_sequence(object.id()) {
                print_str(b" event-kind/signaled/state-seq=");
                print_u64(u64::from(matches!(kind, EventKind::Synchronization)));
                print_str(b"/"); print_u64(u64::from(signaled));
                print_str(b"/"); print_u64(sequence);
            }
            let lease = record.event_leases[0];
            if !lease.is_null() {
                let canonical = handler.event_objects
                    .event_for_lease(lease, nt_kernel_exec::EventLeaseKind::NativeWait)
                    .ok();
                let snapshot = canonical.and_then(|id| handler.event_objects.snapshot(id).ok())
                    .filter(|snapshot| snapshot.native_identity == object.id()
                        && handler.event_objects.id_for_native(object.id()) == Some(snapshot.id));
                print_str(b" event-lease-valid=");
                print_u64(u64::from(snapshot.is_some()));
                if let Some(snapshot) = snapshot {
                    print_str(b" canonical-waits=");
                    print_u64(u64::from(snapshot.native_wait_leases));
                    match snapshot.owner {
                        nt_kernel_exec::EventObjectOwner::Process {
                            process_id, process_generation,
                        } => {
                            print_str(b" event-owner=process/");
                            print_u64(process_id); print_str(b"/"); print_u64(process_generation);
                        }
                        nt_kernel_exec::EventObjectOwner::Provider { domain, generation } => {
                            print_str(b" event-owner=provider/");
                            print_u64(domain); print_str(b"/"); print_u64(generation);
                            print_str(b"/local=");
                            print_u64(snapshot.provider_local_identity.unwrap_or(0));
                        }
                    }
                }
            }
        }
    }
    print_str(b"\n");
}
