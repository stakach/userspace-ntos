//! Finite, read-only thread evidence for startup service readiness.
//! Each sample requires a unique committed execution role and a live thread binding.

use crate::*;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_user_host::object_wait::diagnostic::{
    classify_wait_target, CurrentWaitTarget, ObjectWaitTargetStamp, WaitTargetClassification,
};
use nt_user_host::startup_thread_sample::StartupThreadSampleRoster;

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
static mut LAST_WINLOGON_FAULT: Option<WinlogonFaultWitness> = None;
static mut PROBED_WINLOGON_FAULT: Option<WinlogonFaultWitness> = None;
static mut WINLOGON_BINDING_PROBES: u8 = 0;

#[derive(Clone, Copy, Eq, PartialEq)]
struct WinlogonFaultWitness {
    process: nt_user_host::process_identity::ProcessIdentity,
    tid: u64,
    thread_generation: u64,
    tcb: u64,
    ssn: u64,
    rip: u64,
    reply_kind: u64,
    reply_index: u64,
}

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
    print_str(b" n/t-ms/pi/pid/pgen/tid/tgen/tcb/wait-seq/object/age-ms/lsa-event-present/lsa-event-signaled/lsa-event-ever-set/srm-connected/regs-valid=");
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
    }
    let debug = win32k_glue::trace_hosted_tcb_debug_state(
        b"startup-readiness-sample", binding.tcb, 0,
    );
    if matches!(role, nt_exe_image::HostedProcessRole::InteractiveShellBootstrap) {
        if let Some(state) = debug.filter(|state| {
            valid && state[win32k_glue::TCB_DBG_STATE] == 5
                && state[win32k_glue::TCB_DBG_PENDING_FAULT] == 2
        }) {
            print_str(b"[startup-userinit-owner] pi/pgen/tid/tgen/tcb/ssn/rip/rsp/tcb-state/fault/reply-kind/reply-index=");
            for (position, value) in [
                target.pi as u64, process_generation, binding.tid, lifetime.generation(),
                binding.tcb, regs[3], regs[0], regs[1],
                state[win32k_glue::TCB_DBG_STATE],
                state[win32k_glue::TCB_DBG_PENDING_FAULT],
                state[win32k_glue::TCB_DBG_CALL_REPLY_KIND],
                state[win32k_glue::TCB_DBG_CALL_REPLY_INDEX],
            ].into_iter().enumerate() {
                if position != 0 { print_str(b"/"); }
                print_hex_u64(value);
            }
            print_str(b"\n");
        }
        service_sec_image::trace_userinit_gui_continuation_state(binding, lifetime);
    }
    // The registered Winlogon main thread can stall after profile setup with a
    // retained UnknownSyscall. Name the saved service number and return context
    // from the same checked TCB reads, without assuming a PID, TID or image VA.
    if matches!(role, nt_exe_image::HostedProcessRole::InteractiveLogon) {
        service_sec_image::trace_initial_thread_wait_state(binding);
        if let Some(state) = debug.filter(|state| {
            state[win32k_glue::TCB_DBG_STATE] == 5
                && state[win32k_glue::TCB_DBG_PENDING_FAULT] == 2
        }).filter(|_| valid) {
            print_str(b"[startup-winlogon-fault] pi/pgen/tid/tgen/tcb/ssn/rip/rsp/rcx/r11/reply-kind/reply-index=");
            for (position, value) in [
                target.pi as u64, process_generation, binding.tid, lifetime.generation(),
                binding.tcb, regs[3], regs[0], regs[1], regs[5], regs[13],
                state[win32k_glue::TCB_DBG_CALL_REPLY_KIND],
                state[win32k_glue::TCB_DBG_CALL_REPLY_INDEX],
            ].into_iter().enumerate() {
                if position != 0 { print_str(b"/"); }
                print_hex_u64(value);
            }
            print_str(b"\n");
            let witness = WinlogonFaultWitness {
                process, tid: binding.tid, thread_generation: lifetime.generation(),
                tcb: binding.tcb, ssn: regs[3], rip: regs[0],
                reply_kind: state[win32k_glue::TCB_DBG_CALL_REPLY_KIND],
                reply_index: state[win32k_glue::TCB_DBG_CALL_REPLY_INDEX],
            };
            if matches!(witness.ssn, 0x1007 | 0x1286) {
                service_sec_image::trace_winlogon_gui_wait_state(binding.tcb);
            }
            if LAST_WINLOGON_FAULT == Some(witness)
                && PROBED_WINLOGON_FAULT != Some(witness)
                && WINLOGON_BINDING_PROBES < 5
            {
                // The probe is read only, but each native query can schedule other work.
                // Retain the exact role owner before reporting the observations.
                WINLOGON_BINDING_PROBES += 1;
                if probe_winlogon_reply_binding(handler_ptr, target, binding, lifetime, witness) {
                    PROBED_WINLOGON_FAULT = Some(witness);
                }
            }
            LAST_WINLOGON_FAULT = Some(witness);
        } else {
            LAST_WINLOGON_FAULT = None;
        }
    }
}

/// Query the exact retained CALLS cap first, or a bounded page of root-owned
/// caps if no unique row exists. A missing match is always inconclusive.
unsafe fn probe_winlogon_reply_binding(
    handler_ptr: *const ExecNtHandler,
    target: nt_exe_image::SpawnTarget,
    binding: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    lifetime: nt_process::ThreadLifetime,
    witness: WinlogonFaultWitness,
) -> bool {
    const MAX_SLOTS: usize = 512;
    let (candidate, rows) =
        spawn_hosts::shared_ingress::owner::runtime::diagnostic_reply_for_binding(
            binding, witness.ssn,
        );
    let pool_len = wait_reply_pool_ref().len();
    let start = if candidate.is_some() { 0 } else {
        usize::from(WINLOGON_BINDING_PROBES - 1) * MAX_SLOTS
    };
    let examined = if candidate.is_some() { 0 } else {
        pool_len.saturating_sub(start).min(MAX_SLOTS)
    };
    let mut queried = 0u64;
    let mut errors = 0u64;
    let mut matches = [0u64; 4];
    let mut match_slots = [0u64; 4];
    let mut match_count = 0usize;
    let mut row_binding = 5u64; // no unique row
    let mut row_pool_slot = u64::MAX;
    let mut row_pool_state = u64::MAX;
    if let Some((cap, _, _, _)) = candidate {
        let before = wait_reply_pool_ref().find_cap(cap);
        let before_state = before.and_then(|identity| wait_reply_pool_ref().state(identity).ok());
        queried += 1;
        row_binding = match spawn_hosts::query_component_reply_binding(binding.tcb, cap) {
            Ok(nt_component_suspension::ReplyBindingObservation::Free) => 0,
            Ok(nt_component_suspension::ReplyBindingObservation::Offered) => 1,
            Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget) => 2,
            Ok(nt_component_suspension::ReplyBindingObservation::BoundElsewhere) => 3,
            Err(_) => { errors += 1; 4 },
        };
        if before != wait_reply_pool_ref().find_cap(cap)
            || before_state != before.and_then(|identity| wait_reply_pool_ref().state(identity).ok())
        { return false; }
        if let Some(identity) = before {
            row_pool_slot = identity.slot() as u64;
            row_pool_state = before_state.map_or(u64::MAX, reply_slot_state_code);
        }
        if row_binding == 2 {
            matches[0] = cap;
            match_slots[0] = row_pool_slot;
            match_count = 1;
        }
    }
    for index in start..start + examined {
        let Some(identity) = wait_reply_pool_ref().at(index) else { continue; };
        let state = wait_reply_pool_ref().state(identity).ok();
        queried += 1;
        match spawn_hosts::query_component_reply_binding(binding.tcb, identity.cap()) {
            Ok(nt_component_suspension::ReplyBindingObservation::BoundToTarget) => {
                if wait_reply_pool_ref().at(index) != Some(identity)
                    || wait_reply_pool_ref().state(identity).ok() != state
                { return false; }
                if match_count < matches.len() {
                    matches[match_count] = identity.cap();
                    match_slots[match_count] = identity.slot() as u64;
                }
                match_count += 1;
            }
            Err(_) => errors += 1,
            _ => {}
        }
    }
    let handler = &*handler_ptr;
    if handler.unique_live_execution_target(nt_exe_image::HostedProcessRole::InteractiveLogon)
        != Some((target, witness.process))
        || handler.hosted_main_thread_sample_owner(target.pi) != Some((binding, lifetime))
    { return false; }
    print_str(b"[startup-winlogon-reply-binding] pi/tid/tgen/tcb/ssn/rip/reply-kind/index/rows/row-cap/row-seq/row-recycled/row-released/row-binding/row-slot/row-state/pool-len/start/examined/queried/errors/matches=");
    for (position, value) in [
        target.pi as u64, binding.tid, lifetime.generation(), binding.tcb,
        witness.ssn, witness.rip, witness.reply_kind, witness.reply_index,
        rows as u64, candidate.map_or(0, |row| row.0),
        candidate.map_or(0, |row| row.1),
        candidate.map_or(0, |row| u64::from(row.2)),
        candidate.map_or(0, |row| u64::from(row.3)),
        row_binding, row_pool_slot, row_pool_state,
        pool_len as u64, start as u64, examined as u64, queried, errors, match_count as u64,
    ].into_iter().enumerate() {
        if position != 0 { print_str(b"/"); }
        print_hex_u64(value);
    }
    for index in 0..match_count.min(matches.len()) {
        print_str(b" cap/slot/hosted-owned=");
        print_hex_u64(matches[index]); print_str(b"/");
        print_u64(match_slots[index]); print_str(b"/");
        print_u64(u64::from(spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(matches[index])));
    }
    print_str(b"\n");
    errors == 0 && (candidate.is_some() || start + examined >= pool_len)
}

fn reply_slot_state_code(state: nt_component_suspension::RootReplySlotState) -> u64 {
    use nt_component_suspension::RootReplySlotState;
    match state {
        RootReplySlotState::Vacant => 0,
        RootReplySlotState::Free => 1,
        RootReplySlotState::Reserved => 2,
        RootReplySlotState::SparePrepared => 3,
        RootReplySlotState::Used => 4,
        RootReplySlotState::Quarantined => 5,
    }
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
