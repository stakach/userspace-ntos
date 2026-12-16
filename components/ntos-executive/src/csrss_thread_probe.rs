//! Bounded, read-only CSRSS main-thread startup evidence.
//!
//! Role and thread are selected from published hosted metadata and PM lifetime,
//! never an image name, numeric process slot, or remembered TCB alone.

use crate::*;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_hosted_runtime::{SpanOwner, UserCritOwnerWitness};
use nt_user_host::startup_thread_sample::StartupThreadSampleGate;

const SAMPLE_INTERVAL_100NS: u64 = 10 * 10_000_000;
// Cover the observed ~485-second subsystem-ready wait at ten-second cadence.
const SAMPLE_LIMIT: u64 = 52;

static NEXT_SAMPLE_100NS: AtomicU64 = AtomicU64::new(0);
static SAMPLE_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
// The syscall tap sees the entire published CSRSS role, including workers.
static LAST_CSRSS_ROLE_SSN: AtomicU64 = AtomicU64::new(0);
static CSRSS_ROLE_SSN_COUNT: AtomicU64 = AtomicU64::new(0);
static mut GATE: Option<StartupThreadSampleGate<HostedThreadRole>> = None;

// This is copied evidence from a contended USER critical section, never an authority to
// inspect a thread. The short writer claim prevents a torn multiword witness; a contested
// observation is dropped rather than delaying the provider or root.
static USERCRIT_WITNESS_STATE: AtomicU64 = AtomicU64::new(0); // empty, copying, ready
static USERCRIT_OWNER_ETHREAD: AtomicU64 = AtomicU64::new(0);
static USERCRIT_IMAGE_MAP_OWNER: AtomicU64 = AtomicU64::new(0);
static USERCRIT_OWNER_PI: AtomicU64 = AtomicU64::new(0);
static USERCRIT_OWNER_PGEN: AtomicU64 = AtomicU64::new(0);
static USERCRIT_OWNER_TID: AtomicU64 = AtomicU64::new(0);
static USERCRIT_NEXT_SAMPLE_100NS: AtomicU64 = AtomicU64::new(0);
static USERCRIT_SAMPLES: AtomicU64 = AtomicU64::new(0);
const USERCRIT_SAMPLE_LIMIT: u64 = 8;

pub(crate) fn record_usercrit_owner(witness: UserCritOwnerWitness) {
    if witness.ethread == 0 || witness.image_map_owner == 0
        || witness.process_generation == 0 || witness.thread_id == 0 {
        return;
    }
    let state = USERCRIT_WITNESS_STATE.load(Ordering::Acquire);
    if state == 1 || USERCRIT_WITNESS_STATE.compare_exchange(
        state, 1, Ordering::AcqRel, Ordering::Acquire,
    ).is_err() {
        return;
    }
    USERCRIT_OWNER_ETHREAD.store(witness.ethread, Ordering::Relaxed);
    USERCRIT_IMAGE_MAP_OWNER.store(witness.image_map_owner, Ordering::Relaxed);
    USERCRIT_OWNER_PI.store(witness.process_index as u64, Ordering::Relaxed);
    USERCRIT_OWNER_PGEN.store(witness.process_generation, Ordering::Relaxed);
    USERCRIT_OWNER_TID.store(witness.thread_id, Ordering::Relaxed);
    USERCRIT_WITNESS_STATE.store(2, Ordering::Release);
}

fn copied_usercrit_owner() -> Option<UserCritOwnerWitness> {
    USERCRIT_WITNESS_STATE.compare_exchange(2, 1, Ordering::AcqRel, Ordering::Acquire).ok()?;
    let witness = UserCritOwnerWitness {
        ethread: USERCRIT_OWNER_ETHREAD.load(Ordering::Relaxed),
        image_map_owner: USERCRIT_IMAGE_MAP_OWNER.load(Ordering::Relaxed),
        process_index: USERCRIT_OWNER_PI.load(Ordering::Relaxed) as usize,
        process_generation: USERCRIT_OWNER_PGEN.load(Ordering::Relaxed),
        thread_id: USERCRIT_OWNER_TID.load(Ordering::Relaxed),
    };
    USERCRIT_WITNESS_STATE.store(2, Ordering::Release);
    Some(witness)
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct UserCritSampleOwner {
    span: SpanOwner,
    badge: u64,
    tcb: u64,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
}

/// Resolve the copied ETHREAD witness through the current CSRSS role and admitted hosted
/// thread. A numeric PI, TID, badge or TCB by itself never authorizes a register read.
fn live_usercrit_owner(
    handler: &ExecNtHandler,
    witness: UserCritOwnerWitness,
) -> Option<UserCritSampleOwner> {
    let (target, process) = handler.unique_live_execution_target(
        nt_exe_image::HostedProcessRole::Win32Subsystem,
    )?;
    let badge = handler.hosted_thread_badge_for_tid(witness.thread_id)?;
    let span = witness.select(
        Some((target.pi, target.generation)),
        handler.observed_span_owner(witness.process_index, witness.thread_id, badge),
        handler.pm.thread_kernel_object(u32::try_from(witness.thread_id).ok()?),
    )?;
    let tcb = handler.hosted_thread_tcb_for_badge(badge).filter(|tcb| *tcb > 1)?;
    let caller = handler.capture_provider_logical_caller(
        witness.process_index, witness.thread_id, badge, tcb,
    )?;
    if caller.process() != process || caller.thread().generation() != span.thread_generation {
        return None;
    }
    Some(UserCritSampleOwner { span, badge, tcb, caller })
}

fn usercrit_frame_is_current(
    owner: UserCritSampleOwner,
    lane: nt_component_suspension::LaneHandle,
    key: nt_component_suspension::SuspensionKey,
    dispatch: u64,
) -> bool {
    let lanes = unsafe { &*core::ptr::addr_of!(service_sec_image::COMPONENT_SUSPENSIONS) };
    lanes.frames().any(|(current_lane, frame)| {
        let Some(client) = frame.owner.hosted_client() else { return false };
        current_lane == lane && frame.key == key && frame.owner.dispatch_id == dispatch
            && (client.client_pi as usize, client.client_generation,
                client.client_tid, client.client_badge)
                == (owner.span.process_index, owner.span.process_generation,
                    owner.span.thread_id, owner.badge)
    })
}

/// The pinned image's static USER_CRIT is readable in root while the same image-map
/// generation remains installed. This comparison classifies a sample as current or
/// historical; it never grants thread, lock, or Reply authority.
unsafe fn current_usercrit_owner(witness: UserCritOwnerWitness) -> Option<u64> {
    let map_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
    if map_owner == 0 || map_owner != witness.image_map_owner { return None; }
    const OWNER_OFFSET: u64 = 0x23c120 + 8;
    let current = core::ptr::read_volatile(
        (win32k_subsystem::WIN32K_CODE_VA + OWNER_OFFSET) as *const u64,
    );
    (WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire) == map_owner).then_some(current)
}

unsafe fn sample_usercrit_owner(now_100ns: u64) {
    if USERCRIT_SAMPLES.load(Ordering::Acquire) >= USERCRIT_SAMPLE_LIMIT
        || now_100ns < USERCRIT_NEXT_SAMPLE_100NS.load(Ordering::Acquire) {
        return;
    }
    let Some(witness) = copied_usercrit_owner() else { return };
    let Ok(handler_ptr) = service_sec_image::registry_live_handler_pointer() else { return };
    let Some(owner) = live_usercrit_owner(&*handler_ptr, witness) else { return };
    let ordinal = USERCRIT_SAMPLES.fetch_add(1, Ordering::AcqRel) + 1;
    USERCRIT_NEXT_SAMPLE_100NS.store(
        now_100ns.saturating_add(SAMPLE_INTERVAL_100NS), Ordering::Release,
    );

    // Resolve frame metadata before debug IPC. No handler or suspension-table borrow crosses
    // the register read; all later attribution is checked against the exact live owner again.
    let lane = {
        let lanes = &*core::ptr::addr_of!(service_sec_image::COMPONENT_SUSPENSIONS);
        lanes.frames().find_map(|(lane, frame)| {
            let client = frame.owner.hosted_client()?;
            ((client.client_pi as usize, client.client_generation,
                client.client_tid, client.client_badge)
                == (owner.span.process_index, owner.span.process_generation,
                    owner.span.thread_id, owner.badge))
                .then_some((lane, frame.key, frame.owner.dispatch_id))
        })
    };
    let _message = ipc_message::SavedMessageBuffer::capture();
    let mut regs = [0u64; 20];
    let valid = win32k_glue::tcb_read_regs20_checked(owner.tcb, &mut regs);
    if live_usercrit_owner(&*handler_ptr, witness) != Some(owner) { return; }
    let current_lock_owner = current_usercrit_owner(witness);

    print_str(b"[usercrit-owner-thread] n/t-ms/ethread/pi/pgen/tid/tgen/badge/tcb/regs-valid=");
    for (index, value) in [ordinal, now_100ns / 10_000, witness.ethread,
        owner.span.process_index as u64, owner.span.process_generation,
        owner.span.thread_id, owner.span.thread_generation, owner.badge, owner.tcb,
        u64::from(valid)].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    if valid {
        print_str(b" rip=0x"); print_hex_u64(regs[0]);
        print_str(b" rsp=0x"); print_hex_u64(regs[1]);
    }
    print_str(b" current-lock-owner=");
    if let Some(current) = current_lock_owner {
        print_hex_u64(current);
        print_str(if current == witness.ethread { b" still-held=1" } else { b" still-held=0" });
    } else {
        print_str(b"unknown still-held=unknown");
    }
    print_str(b"\n");
    if let Some((lane, key, dispatch)) = lane.filter(|(lane, key, dispatch)| {
        usercrit_frame_is_current(owner, *lane, *key, *dispatch)
    }) {
        let binding = {
            let lanes = &*core::ptr::addr_of!(service_sec_image::COMPONENT_SUSPENSIONS);
            let binding = lanes.binding(lane).ok();
            let mut record = nt_printf::record::RecordBuffer::<512>::new();
            use core::fmt::Write;
            let _ = writeln!(record,
                "[usercrit-owner-lane] lane={}/{} dispatch={} key={:?} phase={:?} top={:?} executor={:?}",
                lane.index, lane.generation, dispatch, key, lanes.phase(lane),
                lanes.top(lane).map(|top| top.map(|frame| (frame.key, frame.owner.dispatch_id))),
                binding.map(|binding| binding.executor_id));
            sel4_rt::print_record(if record.overflowed() {
                b"[usercrit-owner-lane] record-truncated\n"
            } else { record.bytes() });
            binding
        };
        if let Some(binding) = binding.filter(|binding| binding.executor_id != 0
            && usercrit_frame_is_current(owner, lane, key, dispatch)) {
            let evidence = crate::ingress_observation::lane_execution_evidence(
                lane, binding.executor_id,
            );
            if usercrit_frame_is_current(owner, lane, key, dispatch)
                && (&*core::ptr::addr_of!(service_sec_image::COMPONENT_SUSPENSIONS))
                    .binding(lane).ok()
                    .is_some_and(|current| current.executor_id == binding.executor_id)
                && live_usercrit_owner(&*handler_ptr, witness) == Some(owner) {
                print_str(b"[usercrit-owner-lane-regs] wait-id/sequence/regs-valid/rip/rsp=");
                for value in [evidence.stamp.wait_id, evidence.stamp.sequence,
                    u64::from(evidence.regs_valid), evidence.rip, evidence.rsp] {
                    print_str(b"/"); print_hex_u64(value);
                }
                print_str(b" last-wait=");
                print_str(evidence.stamp.phase_name().as_bytes());
                print_str(b" primitive=");
                print_str(evidence.stamp.primitive_name().as_bytes());
                print_str(b"\n");
            } else {
                print_str(b"[usercrit-owner-lane-regs] matching-frame=stale-after-read\n");
            }
        }
    } else {
        print_str(if lane.is_some() {
            b"[usercrit-owner-lane] matching-frame=stale\n"
        } else {
            b"[usercrit-owner-lane] matching-frame=absent\n"
        });
    }
    // The same exact TCB may have changed state between the two reads. This remains
    // read-only evidence; no Reply, wait, lock, or scheduler state is altered.
    if live_usercrit_owner(&*handler_ptr, witness) == Some(owner) {
        win32k_glue::trace_hosted_tcb_debug_state(b"usercrit-owner-thread", owner.tcb, 0);
    }
}

struct SampleInFlight;

impl Drop for SampleInFlight {
    fn drop(&mut self) {
        SAMPLE_IN_FLIGHT.store(false, Ordering::Release);
    }
}

pub(crate) fn record_syscall(ssn: u64) {
    LAST_CSRSS_ROLE_SSN.store(ssn, Ordering::Relaxed);
    CSRSS_ROLE_SSN_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// Called from the existing periodic-census entry, before its 30-second gate.
/// An in-flight claim excludes overlapping register reads even if a sample
/// lasts longer than the cadence or the census entry reenters.
pub(crate) fn maybe_sample(now_100ns: u64) {
    if SAMPLE_IN_FLIGHT.compare_exchange(false, true,
        Ordering::AcqRel, Ordering::Acquire).is_err() {
        return;
    }
    let _in_flight = SampleInFlight;
    unsafe { sample_usercrit_owner(now_100ns) };
    let due = NEXT_SAMPLE_100NS.load(Ordering::Acquire);
    if due == u64::MAX || now_100ns < due { return; }
    if NEXT_SAMPLE_100NS.compare_exchange(
        due, now_100ns.saturating_add(SAMPLE_INTERVAL_100NS),
        Ordering::AcqRel, Ordering::Acquire,
    ).is_err() {
        return;
    }
    unsafe { sample_once(now_100ns) }
}

unsafe fn sample_once(now_100ns: u64) {
    let Ok(handler_ptr) = service_sec_image::registry_live_handler_pointer() else { return };
    // Copy exact identities and wait evidence before diagnostic seL4 calls.
    // The handler borrow ends here and does not cross an IPC buffer mutation.
    let ((target, process), binding, lifetime, smss_wait) = {
        let handler = &*handler_ptr;
        let Some((target, process)) = handler.unique_live_execution_target(
            nt_exe_image::HostedProcessRole::Win32Subsystem,
        ) else { return };
        let Some((binding, lifetime)) = handler.hosted_main_thread_sample_owner(target.pi)
            else { return };
        if binding.process != process { return; }
        let smss_wait = handler.unique_live_execution_target(
            nt_exe_image::HostedProcessRole::NativeSession,
        ).and_then(|(smss_target, smss_process)| {
            object_wait::object_waiter_oldest_unselected_for_process(
                smss_target.pi, smss_process, now_100ns,
            )
        });
        ((target, process), binding, lifetime, smss_wait)
    };

    let ordinal = {
        let gate = &mut *core::ptr::addr_of_mut!(GATE);
        if gate.is_none() {
            *gate = StartupThreadSampleGate::new(binding, lifetime,
                SAMPLE_INTERVAL_100NS, SAMPLE_LIMIT);
        }
        let Some(ordinal) = gate.as_mut().and_then(|gate| {
            gate.claim_sample(Some(binding), Some(lifetime), now_100ns)
        }) else { return };
        ordinal
    };
    if ordinal == SAMPLE_LIMIT {
        NEXT_SAMPLE_100NS.store(u64::MAX, Ordering::Release);
    }

    // Both diagnostic seL4 calls use the executive IPC buffer. Preserve the
    // enclosing received message, including on an early stale-owner return.
    let _message = ipc_message::SavedMessageBuffer::capture();
    // No handler or gate borrow crosses the seL4 register read. Recheck the
    // current exact owner before reporting any sampled state.
    let mut regs = [0u64; 20];
    let valid = win32k_glue::tcb_read_regs20_checked(binding.tcb, &mut regs);
    let exact_after = (&*handler_ptr).hosted_main_thread_sample_owner(target.pi)
        == Some((binding, lifetime))
        && (&*handler_ptr).unique_live_execution_target(
            nt_exe_image::HostedProcessRole::Win32Subsystem,
        ) == Some((target, process));
    if !exact_after { return; }

    let process_generation = match binding.process.generation {
        nt_types::ProcessGeneration::Hosted(generation)
        | nt_types::ProcessGeneration::Temporary(generation) => generation,
    };
    print_str(b"[csrss-main-sample] n/t-ms/pi/pid/pgen/tid/tgen/badge/tcb/last-role-ssn/role-ssn-count/smss-wait-seq/object/age-ms/regs-valid=");
    for (index, value) in [
        ordinal, now_100ns / 10_000, target.pi as u64, u64::from(binding.process.pid),
        process_generation, binding.tid, lifetime.generation(), binding.badge,
        binding.tcb, LAST_CSRSS_ROLE_SSN.load(Ordering::Relaxed),
        CSRSS_ROLE_SSN_COUNT.load(Ordering::Relaxed),
        smss_wait.map_or(0, |(sequence, _, _)| sequence),
        smss_wait.map_or(0, |(_, object, _)| object),
        smss_wait.map_or(0, |(_, _, age)| age / 10_000),
        u64::from(valid),
    ].into_iter().enumerate() {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    if valid {
        print_str(b" rip=0x"); print_hex_u64(regs[0]);
        print_str(b" rsp=0x"); print_hex_u64(regs[1]);
    }
    print_str(b"\n");
    win32k_glue::trace_hosted_tcb_debug_state(b"csrss-main-sample", binding.tcb, 0);
}
