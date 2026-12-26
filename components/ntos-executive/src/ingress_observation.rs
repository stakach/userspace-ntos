//! Copied ingress evidence, never scheduling or admission authority.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_hosted_runtime::{
    WaitLatencyInterval, WaitLatencyKey, WaitLatencyLedger, WaitLatencyOwner, WaitLatencyRole,
    WaitLatencyThreadIdentity,
};

use crate::object_wait::ObjectWaiterRecord;

// An observation can be dropped when the census interrupts another observation.
// Neither this lock nor a full ledger may alter the retained wait or Reply.
static WAIT_LATENCY_BUSY: AtomicBool = AtomicBool::new(false);
static WAIT_LATENCY_SKIPPED: AtomicU64 = AtomicU64::new(0);
static mut WAIT_LATENCY: WaitLatencyLedger<256> = WaitLatencyLedger::new();

struct WaitLatencyGuard;
impl Drop for WaitLatencyGuard {
    fn drop(&mut self) { WAIT_LATENCY_BUSY.store(false, Ordering::Release); }
}

fn with_wait_latency<R>(f: impl FnOnce(&mut WaitLatencyLedger<256>) -> R) -> Option<R> {
    if WAIT_LATENCY_BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        WAIT_LATENCY_SKIPPED.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let _guard = WaitLatencyGuard;
    Some(f(unsafe { &mut *core::ptr::addr_of_mut!(WAIT_LATENCY) }))
}

fn object_wait_key(record: &ObjectWaiterRecord) -> WaitLatencyKey {
    let process_generation = match record.caller.process().generation {
        nt_types::ProcessGeneration::Hosted(value)
        | nt_types::ProcessGeneration::Temporary(value) => value,
    };
    WaitLatencyKey {
        process_index: record.pi as u64,
        process_generation,
        thread_id: record.tid,
        thread_generation: record.caller.thread().generation(),
        badge: record.caller.badge(),
        tcb: record.caller.tcb(),
        wait_sequence: record.sequence,
        reply: record.reply_cap,
    }
}

pub(crate) fn object_wait_parked(
    record: &ObjectWaiterRecord,
    role: Option<nt_exe_image::HostedProcessRole>,
    now_100ns: u64,
) {
    let key = object_wait_key(record);
    let role = match role {
        Some(nt_exe_image::HostedProcessRole::NativeSession) => WaitLatencyRole::SessionManager,
        Some(nt_exe_image::HostedProcessRole::Win32Subsystem) => WaitLatencyRole::ClientServer,
        Some(nt_exe_image::HostedProcessRole::InteractiveLogon) => WaitLatencyRole::Winlogon,
        Some(nt_exe_image::HostedProcessRole::ServiceControlManager) => WaitLatencyRole::Services,
        Some(nt_exe_image::HostedProcessRole::InteractiveShellBootstrap) => WaitLatencyRole::Userinit,
        Some(nt_exe_image::HostedProcessRole::InteractiveShell) => WaitLatencyRole::Explorer,
        Some(_) => WaitLatencyRole::Other,
        None => WaitLatencyRole::Unknown,
    };
    let _ = with_wait_latency(|ledger| {
        let _ = ledger.park(key, role, WaitLatencyOwner::Object, now_100ns);
    });
}

pub(crate) fn object_wait_selected(record: &ObjectWaiterRecord, now_100ns: u64) {
    let key = object_wait_key(record);
    let _ = with_wait_latency(|ledger| { let _ = ledger.selected(key, now_100ns); });
}

pub(crate) fn object_wait_reply_delivered(record: &ObjectWaiterRecord, now_100ns: u64) {
    let key = object_wait_key(record);
    let _ = with_wait_latency(|ledger| { let _ = ledger.reply_delivered(key, now_100ns); });
}

pub(crate) fn object_wait_retired_without_reply(record: &ObjectWaiterRecord) {
    let key = object_wait_key(record);
    let _ = with_wait_latency(|ledger| { let _ = ledger.retire_incomplete(key); });
}

/// Call only after independently authenticating the current process and thread
/// generations and TCB. A badge or timer notification is insufficient.
pub(crate) fn authenticated_thread_ingress(
    thread: WaitLatencyThreadIdentity, now_100ns: u64,
) {
    let _ = with_wait_latency(|ledger| {
        let _ = ledger.next_ingress_for_thread(thread, now_100ns);
    });
}

fn append_wait_latency_census(record: &mut nt_printf::record::RecordBuffer<4096>, now: u64) {
    use core::fmt::Write;
    let skipped = WAIT_LATENCY_SKIPPED.load(Ordering::Relaxed);
    let _ = with_wait_latency(|ledger| {
        let counters = ledger.counters();
        let _ = writeln!(record,
            "[wait-owner] t_ms={} live={} skipped={} invalid={} unmatched={} ambiguous={} phase={} full={} clock={} unknown={}",
            now / 10_000, ledger.live_count(), skipped, counters.invalid_identity,
            counters.unmatched, counters.ambiguous_ingress, counters.phase_refusal,
            counters.capacity_overflow, counters.clock_regression, counters.unknown_intervals);
        if let Some(oldest) = ledger.oldest_live() {
            let _ = writeln!(record,
                "[wait-owner-oldest] pi/tid/pgen/tgen/tcb/seq/reply/age-ms={}/{}/{}/{}/{}/{}/{}/{} phase={:?}",
                oldest.key.process_index, oldest.key.thread_id,
                oldest.key.process_generation, oldest.key.thread_generation,
                oldest.key.tcb, oldest.key.wait_sequence, oldest.key.reply,
                now.saturating_sub(oldest.parked_at_100ns) / 10_000, oldest.phase);
        }
        let mut emitted = 0;
        let mut omitted = 0;
        for role in WaitLatencyRole::ALL {
            for interval in [WaitLatencyInterval::ParkToSelected,
                WaitLatencyInterval::SelectedToReply,
                WaitLatencyInterval::ReplyToNextIngress] {
                let sample = ledger.sample(role, WaitLatencyOwner::Object, interval);
                if sample.count != 0 {
                    if emitted < 6 {
                        let _ = writeln!(record,
                            "[wait-owner-sample] role={:?} owner=object interval={:?} n={} total-ms={} max-ms={}",
                            role, interval, sample.count, sample.total_100ns / 10_000,
                            sample.max_100ns / 10_000);
                        emitted += 1;
                    } else {
                        omitted += 1;
                    }
                }
            }
        }
        if omitted != 0 { let _ = writeln!(record, "[wait-owner-sample] omitted={}", omitted); }
    });
}

/// Where a provider lane is executing and where it last blocked. Read-only evidence.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LaneExecutionEvidence {
    pub stamp: nt_provider_wait::ProviderLaneStamp,
    pub regs_valid: bool,
    pub rip: u64,
    pub rsp: u64,
}

/// Copy the lane's own stamp and its executor's saved user context. The register read uses
/// root's IPC buffer, so the message it holds is restored before returning.
pub(crate) unsafe fn lane_execution_evidence(
    lane: nt_component_suspension::LaneHandle,
    executor: u64,
) -> LaneExecutionEvidence {
    let stamp = crate::win32k_glue::provider_wait_page_for_lane(lane)
        .map_or(nt_provider_wait::ProviderLaneStamp::EMPTY, |page| {
            core::ptr::read_volatile(core::ptr::addr_of!((*page).stamp))
        });
    let _message = crate::ipc_message::SavedMessageBuffer::capture();
    let mut regs = [0u64; 20];
    let regs_valid = crate::win32k_glue::tcb_read_regs20_checked(executor, &mut regs);
    LaneExecutionEvidence { stamp, regs_valid, rip: regs[0], rsp: regs[1] }
}

pub(crate) fn print_hold_snapshot(now: u64) {
    use core::fmt::Write;
    unsafe { crate::spawn_hosts::shared_ingress::owner::runtime::trace_ifeo_miss_census(); }
    static HOSTED_CALL_CENSUS_SAMPLES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    let sample_page = HOSTED_CALL_CENSUS_SAMPLES
        .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    let snapshot = unsafe {
        crate::spawn_hosts::shared_ingress::owner::runtime::hold_snapshot()
    };
    let gate = unsafe {
        crate::spawn_hosts::shared_ingress::owner::runtime::delivery_gate_snapshot(sample_page as usize)
    };
    let logical = snapshot.running.and_then(|running| unsafe {
        crate::win32k_glue::dispatch_observation_snapshot(running.lane)
    });
    let mut record = nt_printf::record::RecordBuffer::<4096>::new();
    let _ = writeln!(record, "[ingress-hold] t_ms={} running={:?} oldest={:?} logical={:?}",
        now / 10_000, snapshot.running, snapshot.oldest, logical);
    // A lane that holds root without talking to it names itself here: where it last blocked
    // and where it is executing now.
    if let Some((running, binding)) = snapshot.running
        .and_then(|running| running.binding.map(|binding| (running, binding)))
    {
        let lane = unsafe { lane_execution_evidence(running.lane, binding.executor_id) };
        let _ = writeln!(record,
            "[ingress-hold-lane] t_ms={} lane={}/{} last-wait={} primitive={} wait-id={:#x} sequence={} regs-valid={} rip={:#x} rsp={:#x}",
            now / 10_000, running.lane.index, running.lane.generation,
            lane.stamp.phase_name(), lane.stamp.primitive_name(), lane.stamp.wait_id,
            lane.stamp.sequence, u8::from(lane.regs_valid), lane.rip, lane.rsp);
    }
    let _ = writeln!(record, "[ingress-gate] t_ms={} {:?}", now / 10_000, gate);
    let registry = unsafe { crate::registry_mutation_work::census_snapshot() };
    let _ = writeln!(record, "[registry-work] t_ms={} {:?}", now / 10_000, registry);
    let (messages, info, op) = crate::spawn_hosts::ps_create_parent_progress();
    let _ = writeln!(record, "[ps-create-parent-progress] count={} label={} op={}",
        messages, info >> 12, op);
    append_wait_latency_census(&mut record, now);
    crate::hpet_read_observation::append_census(&mut record);
    crate::calibrated_tsc_clock::append_census(&mut record);
    // Only copied, exact CSRSS-role ALPC ownership is sampled; this does not
    // poll, select, cancel, or wake the retained native request.
    static CSRSS_ALPC_SAMPLES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if CSRSS_ALPC_SAMPLES.load(core::sync::atomic::Ordering::Relaxed) < 16 {
        if let Some(wait) = crate::native_alpc_send_receive_work::csrss_wait_census(now) {
            if wait.parked_ms >= 1_000 {
                CSRSS_ALPC_SAMPLES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                let _ = writeln!(record,
                    "[csrss-wait-live] kind=alpc pi/tid/gen/badge/tcb/seq/port/reply/flight/age-ms={}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                    wait.pi, wait.caller.thread, wait.caller.generation,
                    wait.caller.badge, wait.caller.tcb, wait.sequence, wait.port,
                    wait.reply, wait.flight, wait.parked_ms);
            }
        }
    }
    sel4_rt::print_record(if record.overflowed() {
        b"[ingress-hold] record-truncated\n"
    } else {
        record.bytes()
    });
    // Root-only snapshot: the isolated provider pump records copied dispatch/lane
    // identity, then this census inspects the canonical lane after handoff.
    if let Some((dispatch, lane)) = crate::service_sec_image::cursor_lookup_last_incomplete() {
        let lanes = unsafe { &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS) };
        let mut cursor = nt_printf::record::RecordBuffer::<1024>::new();
        let _ = writeln!(cursor,
            "[cursor-lookup-lane] t_ms={} dispatch={} lane={:?} phase={:?} active={:?} top={:?} external-depth={:?}",
            now / 10_000, dispatch, lane, lanes.phase(lane),
            lanes.active_dispatch_identity(lane),
            lanes.top(lane).map(|top| top.map(|frame| (frame.key, frame.owner.dispatch_id))),
            lanes.external_depth(lane));
        let mut matched = 0;
        for (frame_lane, frame) in lanes.frames() {
            if frame.owner.dispatch_id != dispatch { continue; }
            matched += 1;
            let phase = match &frame.phase {
                nt_component_suspension::SuspensionPhase::Waiting => "waiting",
                nt_component_suspension::SuspensionPhase::Selected { .. } => "selected",
                nt_component_suspension::SuspensionPhase::Resuming { .. } => "resuming",
                nt_component_suspension::SuspensionPhase::ResumingChildParked { .. } => "child-parked",
                nt_component_suspension::SuspensionPhase::ResumingChildQuarantined { .. } => "child-quarantined",
                nt_component_suspension::SuspensionPhase::Cancelled { .. } => "cancelled",
                nt_component_suspension::SuspensionPhase::MaintenanceWaiting { .. } => "maintenance-waiting",
                nt_component_suspension::SuspensionPhase::MaintenanceReady { .. } => "maintenance-ready",
                nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. } => "maintenance-resuming",
                nt_component_suspension::SuspensionPhase::NestedTerminal => "nested-terminal",
                nt_component_suspension::SuspensionPhase::ResumeRefused { .. } => "resume-refused",
            };
            let _ = writeln!(cursor,
                "[cursor-lookup-frame] lane={:?} key={:?} seq={} phase={} owner={:?}",
                frame_lane, frame.key, frame.admission_sequence, phase, frame.owner);
        }
        if matched == 0 {
            let _ = writeln!(cursor, "[cursor-lookup-frame] dispatch={} absent", dispatch);
        }
        sel4_rt::print_record(if cursor.overflowed() {
            b"[cursor-lookup-lane] record-truncated\n"
        } else {
            cursor.bytes()
        });
    }
    print_present_park(now);
    if (gate.retained.iter().any(Option::is_some) || gate.retained_overflow != 0)
        && sample_page < 64
    {
        let mut calls_record = nt_printf::record::RecordBuffer::<4096>::new();
        let _ = writeln!(calls_record, "[ingress-calls] t_ms={} start={} total={} overflow={}",
            now / 10_000, gate.retained_start, gate.retained_total, gate.retained_overflow);
        for call in gate.retained.into_iter().flatten() {
            let (generation_kind, generation) = match call.binding.process.generation {
                nt_user_host::process_identity::ProcessGeneration::Hosted(value) =>
                    ("hosted", value),
                nt_user_host::process_identity::ProcessGeneration::Temporary(value) =>
                    ("temporary", value),
            };
            let _ = writeln!(calls_record,
                "[ingress-call] pi/pid/pgen/tid/badge/tcb/seq/reply/label/ssn/delivered/settlement={}/{}/{}:{}/{}/{}/{}/{}/{}/{}/{}/{}/{}",
                call.binding.pi, call.binding.process.pid, generation_kind, generation,
                call.binding.tid, call.binding.badge, call.binding.tcb,
                call.admission_sequence, call.reply, call.label, call.ssn,
                u8::from(call.delivered), u8::from(call.settlement_prepared));
        }
        sel4_rt::print_record(if calls_record.overflowed() {
            b"[ingress-calls] record-truncated\n"
        } else {
            calls_record.bytes()
        });
    }
    // The eight busiest sites covered under half of the sampled reads; print the tail too.
    let calls = crate::MONOTONIC_CALLS.snapshot::<24>();
    let mut callers = nt_printf::record::RecordBuffer::<4096>::new();
    let _ = write!(callers, "[clock-callers] calls={} sampled={} overflow={}",
        calls.calls, calls.sampled, calls.overflow);
    for sample in calls.top.into_iter().flatten() {
        let location = sample.location;
        let _ = write!(callers, " {}:{}:{}={}", location.file(), location.line(),
            location.column(), sample.samples);
    }
    let _ = writeln!(callers);
    sel4_rt::print_record(if callers.overflowed() {
        b"[clock-callers] record-truncated\n"
    } else {
        callers.bytes()
    });
    unsafe {
        if let Some(oldest) = snapshot.oldest {
            crate::win32k_glue::trace_hosted_tcb_debug_state(
                b"oldest-hosted", oldest.binding.tcb, oldest.reply,
            );
        }
        crate::driver_launch::trace_hosted_system_thread_census();
        crate::spawn_hosts::shared_ingress::owner::runtime::nested::trace_retained_parents();
        crate::driver_launch::trace_hosted_driver_wait_census();
    }
    // Read-only scheduler/Reply snapshots every fifteenth hold, at most eight times.
    static FONT_HOLD_SAMPLES: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if logical.is_some_and(|dispatch| dispatch.ssn == 0x125a) {
        let sample = FONT_HOLD_SAMPLES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        if sample % 15 == 0 && sample < 120 {
            if let Some(running) = snapshot.running {
                if let Some(binding) = running.binding {
                    unsafe { crate::win32k_glue::trace_hosted_tcb_debug_state(
                        b"font-provider", binding.executor_id, binding.reply_object,
                    ); }
                }
            }
            if let Some(caller) = logical.and_then(|dispatch| dispatch.logical_caller) {
                unsafe { crate::win32k_glue::trace_hosted_tcb_debug_state(
                    b"font-caller", caller.tcb(), 0,
                ); }
            }
        }
    }
}

/// Observe a quiet display interval and locate the last presenter.
fn print_present_park(now: u64) {
    use core::fmt::Write;
    let (progress, park) = unsafe {
        let watch = crate::present_park_watch::watch();
        (watch.progress(now), watch.park(now))
    };
    if let Some(progress) = progress {
        let mut record = nt_printf::record::RecordBuffer::<256>::new();
        let _ = writeln!(record,
            "[present-progress] t_ms={} last_ms={} decoded={} retired={} input-since={} lane={}/{} epoch={}",
            now / 10_000, progress.last.at / 10_000, progress.decoded, progress.presents,
            progress.input_since, progress.last.lane_index, progress.last.lane_generation,
            progress.last.epoch);
        sel4_rt::print_record(record.bytes());
    }
    // The input may already have been followed by a present. Both an idle desktop and
    // missing later paint can then have input-since=0. Sample its owner at heartbeat cadence.
    let Some(park) = park.or_else(|| progress.filter(|progress|
        progress.age >= 10 * crate::present_park_watch::STALL_100NS)) else { return; };
    unsafe { crate::hosted_kernel_win32k_source_ioctl::trace_present_work(); }
    let lane = nt_component_suspension::LaneHandle {
        index: park.last.lane_index, generation: park.last.lane_generation,
    };
    let lanes = unsafe { &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS) };
    // The executor comes from the lane's own binding, generation-checked: the TCB that
    // `tcb_read_regs20_checked` reads, as for the running lane in `[ingress-hold-lane]`.
    let binding = lanes.binding(lane);
    let evidence = binding.ok().map(|binding| unsafe {
        lane_execution_evidence(lane, binding.executor_id)
    });
    let mut record = nt_printf::record::RecordBuffer::<1024>::new();
    let _ = writeln!(record,
        "[present-park] t_ms={} age-ms={} presents={} input-since={} lane={}/{} epoch={} executor={:?}",
        now / 10_000, park.age / 10_000, park.presents, park.input_since,
        lane.index, lane.generation, park.last.epoch,
        binding.map(|binding| binding.executor_id));
    if let Some(evidence) = evidence {
        let _ = writeln!(record,
            "[present-park-lane] last-wait={} primitive={} wait-id={:#x} sequence={} regs-valid={} rip={:#x} rsp={:#x}",
            evidence.stamp.phase_name(), evidence.stamp.primitive_name(), evidence.stamp.wait_id,
            evidence.stamp.sequence, u8::from(evidence.regs_valid), evidence.rip, evidence.rsp);
    }
    let _ = writeln!(record,
        "[present-park-frame] phase={:?} active={:?} top={:?} external-depth={:?}",
        lanes.phase(lane), lanes.active_dispatch_identity(lane),
        lanes.top(lane).map(|top| top.map(|frame| (frame.key, frame.owner.dispatch_id))),
        lanes.external_depth(lane));
    sel4_rt::print_record(if record.overflowed() {
        b"[present-park] record-truncated\n"
    } else {
        record.bytes()
    });
}
