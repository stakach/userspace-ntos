//! Native dispatcher-wait records; storage identities are owned by nt-user-host.

use super::{ExecNtHandler, WaitObject, HOSTED_THREAD_WAIT_INITIAL_RESERVE};
use crate::start_menu_latency_trace::StartCallTimingToken;
use nt_user_host::object_wait::{ObjectWaitLatencyStamp, ObjectWaiterIdentity, ObjectWaiterTable};

/// The waiter queue: each record parks one blocked caller.
///
/// A single-object wait (NtWaitForSingleObject) records one wait object in slot 0 of its set
/// (count 1); a multi-object wait (NtWaitForMultipleObjects) records up to `WAITER_MAX_EVENTS`
/// typed wait objects + a `wait_all` flag. Object-wait records are heap-backed and grow with real
/// parked wait demand. The stolen reply-cap pool remains a separate transport resource.
const OBJECT_WAITER_INITIAL_RESERVE: usize = HOSTED_THREAD_WAIT_INITIAL_RESERVE;
/// NT's architectural maximum for one multi-object wait.
pub(super) const WAITER_MAX_EVENTS: usize = 64;

#[derive(Clone, Copy)]
pub(super) struct ObjectWaiterRecord {
    pub(super) caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    pub(super) reply_sent: bool,
    pub(super) reference_followup: Option<(usize, Option<nt_io_completion::FileReferenceRelease>)>,
    pub(super) sequence: u64,
    pub(super) latency: ObjectWaitLatencyStamp,
    pub(super) objects: [WaitObject; WAITER_MAX_EVENTS],
    /// Namespace generations captured when the caller's handles were resolved.
    pub(super) namespace_identities: [u64; WAITER_MAX_EVENTS],
    pub(super) event_leases: [nt_kernel_exec::EventLeaseId; WAITER_MAX_EVENTS],
    pub(super) result_indices: [u8; WAITER_MAX_EVENTS],
    pub(super) count: u8,
    pub(super) wait_all: bool,
    pub(super) alertable: bool,
    pub(super) reply_cap: u64,
    /// Value-only correlation for the exact Call retained by this waiter.
    pub(super) start_timing_token: Option<StartCallTimingToken>,
    pub(super) tid: u64,
    pub(super) pi: usize,
    pub(super) badge: u64,
    pub(super) resume_ip: u64,
    pub(super) resume_sp: u64,
    pub(super) resume_flags: u64,
    pub(super) native_call_transport: bool,
    pub(super) deadline: nt_delay_execution::Deadline,
    /// For `NtWaitForDebugEvent`: the object has to give up an event before the wait can end.
    pub(super) debug_event: Option<crate::debug_event_wait::DebugEventWait>,
}

impl ObjectWaiterRecord {
    const fn empty(caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller) -> Self {
        Self {
            caller,
            reply_sent: false,
            reference_followup: None,
            sequence: 0,
            latency: ObjectWaitLatencyStamp::new(0),
            objects: [WaitObject::FREE; WAITER_MAX_EVENTS],
            namespace_identities: [0; WAITER_MAX_EVENTS],
            event_leases: [nt_kernel_exec::EventLeaseId::NULL; WAITER_MAX_EVENTS],
            result_indices: [0; WAITER_MAX_EVENTS],
            count: 0,
            wait_all: false,
            alertable: false,
            reply_cap: 0,
            start_timing_token: None,
            tid: 0,
            pi: 0,
            badge: 0,
            resume_ip: 0,
            resume_sp: 0,
            resume_flags: 0,
            native_call_transport: false,
            deadline: nt_delay_execution::Deadline::Infinite,
            debug_event: None,
        }
    }

    fn is_valid_for_park(self) -> bool {
        self.count != 0
            && self.count as usize <= WAITER_MAX_EVENTS
            && self.reply_cap != 0
            && self.sequence != 0
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
        sequence: u64,
        objects: &[WaitObject],
        namespace_identities: &[u64],
        event_leases: &[nt_kernel_exec::EventLeaseId],
        result_indices: &[u8],
        wait_all: bool,
        alertable: bool,
        reply_cap: u64,
        start_timing_token: Option<StartCallTimingToken>,
        resume_ip: u64,
        resume_sp: u64,
        resume_flags: u64,
        native_call_transport: bool,
        deadline: nt_delay_execution::Deadline,
        parked_at_100ns: u64,
    ) -> Self {
        let mut record = Self::empty(caller);
        record.sequence = sequence;
        record.latency = ObjectWaitLatencyStamp::new(parked_at_100ns);
        for (index, object) in objects.iter().copied().enumerate() {
            record.objects[index] = object;
            record.namespace_identities[index] = namespace_identities[index];
            record.event_leases[index] = event_leases[index];
            record.result_indices[index] = result_indices[index];
        }
        record.count = objects.len() as u8;
        record.wait_all = wait_all;
        record.alertable = alertable;
        record.reply_cap = reply_cap;
        record.start_timing_token = start_timing_token;
        record.tid = u64::from(caller.thread().thread_id());
        record.pi = caller.pi();
        record.badge = caller.badge();
        record.resume_ip = resume_ip;
        record.resume_sp = resume_sp;
        record.resume_flags = resume_flags;
        record.native_call_transport = native_call_transport;
        record.deadline = deadline;
        record
    }
}

pub(super) static mut OBJECT_WAITERS: ObjectWaiterTable<ObjectWaiterRecord> =
    ObjectWaiterTable::new();

pub(super) fn object_waiter_table_reset() -> bool {
    unsafe { (&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS)).reset(OBJECT_WAITER_INITIAL_RESERVE) }
}

pub(super) fn object_waiter_table_stats() -> (usize, usize, usize, u64, u64) {
    unsafe { (&*core::ptr::addr_of!(OBJECT_WAITERS)).stats() }
}

pub(super) fn object_waiter_len() -> usize {
    unsafe { (&*core::ptr::addr_of!(OBJECT_WAITERS)).slot_len() }
}

#[derive(Clone, Copy)]
pub(super) struct ObjectWaitSnapshot {
    pub(super) reply_cap: u64,
    pub(super) reply_sent: bool,
    pub(super) sequence: u64,
    pub(super) objects: [WaitObject; WAITER_MAX_EVENTS],
    pub(super) count: u8,
    pub(super) wait_all: bool,
    pub(super) alertable: bool,
    pub(super) deadline: nt_delay_execution::Deadline,
}

pub(super) fn object_wait_snapshot_for_caller(
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
) -> Option<ObjectWaitSnapshot> {
    let table = unsafe { &*core::ptr::addr_of!(OBJECT_WAITERS) };
    let mut matches = table.iter().filter(|(_, record)| record.caller == caller);
    let (_, record) = matches.next()?;
    if matches.next().is_some() { return None; }
    Some(ObjectWaitSnapshot {
        reply_cap: record.reply_cap,
        reply_sent: record.reply_sent,
        sequence: record.sequence,
        objects: record.objects,
        count: record.count,
        wait_all: record.wait_all,
        alertable: record.alertable,
        deadline: record.deadline,
    })
}

pub(super) fn object_waiter_record(
    slot: usize,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord)> {
    unsafe {
        (&*core::ptr::addr_of!(OBJECT_WAITERS))
            .get(slot)
            .map(|(identity, record)| (identity, *record))
    }
}

pub(super) fn object_waiter_contains_tid(tid: u64) -> bool {
    unsafe {
        (&*core::ptr::addr_of!(OBJECT_WAITERS))
            .iter()
            .any(|(_, record)| record.tid == tid)
    }
}

pub(super) fn object_waiter_alertable_for_tid(
    tid: u64,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord)> {
    unsafe {
        (&*core::ptr::addr_of!(OBJECT_WAITERS))
            .iter()
            .find(|(identity, record)| {
                record.alertable
                    && record.tid == tid
                    && !(&*core::ptr::addr_of!(OBJECT_WAITERS)).is_claimed(*identity)
            })
            .map(|(identity, record)| (identity, *record))
    }
}

pub(super) fn object_waiter_next_deadline(now: nt_delay_execution::TimeSnapshot) -> Option<u64> {
    unsafe {
        (&*core::ptr::addr_of!(OBJECT_WAITERS))
            .iter()
            .filter(|(identity, _)| !(&*core::ptr::addr_of!(OBJECT_WAITERS)).is_claimed(*identity))
            .filter_map(|(_, record)| record.deadline.monotonic_target(now))
            .min()
    }
}

/// A snapshot of the oldest unselected exact owner. Claimed Reply rows have
/// already left the scheduling phase and are measured at final retirement.
pub(super) fn object_waiter_oldest_unselected(now_100ns: u64)
    -> Option<(ObjectWaiterRecord, u64)> {
    unsafe {
        let table = &*core::ptr::addr_of!(OBJECT_WAITERS);
        table.iter()
            .filter(|(identity, _)| !table.is_claimed(*identity))
            .filter_map(|(_, record)| record.latency.parked_age_100ns(now_100ns)
                .map(|age| (record, age)))
            .max_by_key(|(record, age)| (*age, core::cmp::Reverse(record.sequence)))
            .map(|(record, age)| (*record, age))
    }
}

/// Copied wait age for one role-validated process generation. This is diagnostic only;
/// it neither claims a Reply nor changes the dispatcher's selection order.
pub(super) fn object_waiter_oldest_unselected_for_process(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    now_100ns: u64,
) -> Option<(u64, u64, u64)> {
    object_waiter_oldest_unselected_for_owner(pi, process, None, now_100ns)
}

/// The same copied observation restricted to a published main thread. A worker
/// wait cannot be reported as the main thread's startup dependency.
pub(super) fn object_waiter_oldest_unselected_for_thread(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    tid: u64,
    now_100ns: u64,
) -> Option<(u64, u64, u64)> {
    object_waiter_oldest_unselected_exact_for_thread(pi, process, tid, now_100ns)
        .map(|(_, record, age)| (record.sequence, record.objects[0].raw(), age))
}

/// Copy an exact unclaimed wait for read-only diagnostics. The storage identity
/// must be rechecked after native register reads before describing its target.
pub(super) fn object_waiter_oldest_unselected_exact_for_thread(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    tid: u64,
    now_100ns: u64,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord, u64)> {
    unsafe {
        let table = &*core::ptr::addr_of!(OBJECT_WAITERS);
        table.iter()
            .filter(|(identity, record)| record.pi == pi
                && record.caller.process() == process
                && record.tid == tid
                && !table.is_claimed(*identity))
            .filter_map(|(identity, record)| record.latency.parked_age_100ns(now_100ns)
                .map(|age| (identity, *record, age)))
            .max_by_key(|(_, record, age)| (*age, core::cmp::Reverse(record.sequence)))
    }
}

pub(super) fn object_waiter_exact_unselected_for_thread(
    identity: ObjectWaiterIdentity,
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    tid: u64,
    sequence: u64,
) -> Option<ObjectWaiterRecord> {
    unsafe {
        let table = &*core::ptr::addr_of!(OBJECT_WAITERS);
        table.get_exact(identity)
            .filter(|record| record.pi == pi
                && record.caller.process() == process
                && record.tid == tid
                && record.sequence == sequence
                && !table.is_claimed(identity))
            .copied()
    }
}

fn object_waiter_oldest_unselected_for_owner(
    pi: usize,
    process: nt_user_host::process_identity::ProcessIdentity,
    tid: Option<u64>,
    now_100ns: u64,
) -> Option<(u64, u64, u64)> {
    unsafe {
        let table = &*core::ptr::addr_of!(OBJECT_WAITERS);
        table.iter()
            .filter(|(identity, record)| record.pi == pi
                && record.caller.process() == process
                && tid.is_none_or(|tid| record.tid == tid)
                && !table.is_claimed(*identity))
            .filter_map(|(_, record)| record.latency.parked_age_100ns(now_100ns)
                .map(|age| (record.sequence, record.objects[0].raw(), age)))
            .max_by_key(|(sequence, _, age)| (*age, core::cmp::Reverse(*sequence)))
    }
}

/// Make the parked wait of `tid` one for a debug event.
pub(super) fn object_waiter_expect_debug_event(
    tid: u64,
    wait: crate::debug_event_wait::DebugEventWait,
) {
    let table = unsafe { &mut *core::ptr::addr_of_mut!(OBJECT_WAITERS) };
    let identity = table.iter().find(|(_, record)| record.tid == tid).map(|(identity, _)| identity);
    let expected = identity
        .is_some_and(|identity| table.update_exact(identity, |record| record.debug_event = Some(wait)));
    assert!(expected, "a parked debugger wait lost its row");
}

pub(super) fn object_waiter_park(
    record: ObjectWaiterRecord,
    role: Option<nt_exe_image::HostedProcessRole>,
) -> bool {
    if !record.is_valid_for_park() {
        return false;
    }
    let parked = unsafe {
        (&mut *core::ptr::addr_of_mut!(OBJECT_WAITERS))
            .insert(record)
            .is_ok()
    };
    if parked {
        crate::ingress_observation::object_wait_parked(
            &record, role, crate::monotonic_time_100ns(),
        );
    }
    parked
}

pub(super) fn object_waiter_next_after_sequence(
    sequence: u64,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord)> {
    object_waiter_next_after_sequence_matching(sequence, |_| true)
}

/// Copy the next wait that names `target` before probing readiness. Mixed wait sets can
/// invoke other object owners, so readiness must run outside the table borrow.
pub(super) fn object_waiter_next_naming_after_sequence(
    sequence: u64,
    target: WaitObject,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord)> {
    object_waiter_next_after_sequence_matching(sequence, |record| {
        record.objects.get(..record.count as usize)
            .is_some_and(|objects| objects.contains(&target))
    })
}

fn object_waiter_next_after_sequence_matching(
    sequence: u64,
    matches: impl Fn(&ObjectWaiterRecord) -> bool,
) -> Option<(ObjectWaiterIdentity, ObjectWaiterRecord)> {
    unsafe {
        let table = &*core::ptr::addr_of!(OBJECT_WAITERS);
        table.iter()
            .filter(|(identity, _)| !table.is_claimed(*identity))
            .filter(|(_, record)| record.sequence > sequence && matches(record))
            .min_by_key(|(_, record)| record.sequence)
            .map(|(identity, record)| (identity, *record))
    }
}

pub(super) fn object_waiter_is_claimed(identity: ObjectWaiterIdentity) -> bool {
    unsafe { (&*core::ptr::addr_of!(OBJECT_WAITERS)).is_claimed(identity) }
}

pub(super) fn release_wait_reference_step(
    handler: &mut ExecNtHandler,
    record: ObjectWaiterRecord,
    index: usize,
) -> Result<Option<nt_io_completion::FileReferenceRelease>, u32> {
    if index >= record.count as usize {
        return Err(nt_fs::STATUS_INVALID_PARAMETER);
    }
    let object = record.objects[index];
    if object.kind() == WaitObject::KIND_FILE {
        handler.file_completion.release_file(object.id()).map(Some)
    } else {
        handler.release_wait_object_reference(object, record.event_leases[index])?;
        Ok(None)
    }
}

pub(super) fn finish_wait_reference_step(
    handler: &mut ExecNtHandler,
    release: Option<nt_io_completion::FileReferenceRelease>,
) -> Result<(), u32> {
    if let Some(release) = release {
        crate::file_reference_retirement::followup(handler, release)?;
    }
    Ok(())
}
