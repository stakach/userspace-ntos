//! #605: value-only ownership receipts for the pinned LiberNT USER cursor queue.
//!
//! The released win32k.sys owns cursor policy. These observations never write a USER object,
//! change a cursor, or turn a missing pointer into a synthetic queue. The provider allocation
//! catalog must pin every THREADINFO and queue span before either is read.

use super::*;
use core::sync::atomic::{AtomicU64, Ordering};
use nt_user_callback::{
    classify_cursor_resource, CursorProbeEvent, CursorProbeKey, CursorProbeStage,
    CursorResourceIdentity, CursorResourceName, CursorResourceSnapshot,
};

// Pinned LiberNT msgqueue.h:46-93, x64 layout. The released win32k.sys independently reads
// THREADINFO.MessageQueue@+0x60 and queue.CursorObject@+0x168 at VMA 0x75ab2/0x75ab6.
const CURSOR_OBJECT_OFF: u64 = 0x168;
// Pinned LiberNT CURICON_OBJECT (cursoricon.h) x64: PROCMARKHEAD, pcurNext,
// UNICODE_STRING strName, atomModName, rt, CURSORF_flags. Only scalars are read.
const CURSOR_HEAD_HANDLE_OFF: u64 = 0;
const CURSOR_RESOURCE_NAME_OFF: u64 = 0x30;
const CURSOR_MODULE_ATOM_OFF: u64 = 0x38;
const CURSOR_RESOURCE_TYPE_OFF: u64 = 0x3a;
const CURSOR_RESOURCE_FLAGS_OFF: u64 = 0x3c;
const CURSOR_OBJECT_SPAN: u64 = 0x40;
static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static PUMP_QUEUE_SAMPLE_COUNT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
struct QueueSample {
    pti: u64,
    queue: u64,
    cursor: u64,
    resource: Option<CursorResourceIdentity>,
    owner_tid: u64,
}

/// All four allocations (queue, cursor, table and entry) are pinned by the caller or here.
/// The queue's CursorObject is rechecked by sample_queue before any identity is published.
unsafe fn sample_cursor_resource(cursor: u64) -> Option<CursorResourceIdentity> {
    if cursor == 0 {
        return None;
    }
    let (_, cursor_pin) =
        with_provider_allocations(|catalog| catalog.pin_containing(cursor, CURSOR_OBJECT_SPAN))?
            .ok()?;
    let result = (|| {
        let handle = read_volatile((cursor + CURSOR_HEAD_HANDLE_OFF) as *const u64);
        if handle > u32::MAX as u64 {
            return None;
        }
        let low = handle & 0xffff;
        if !(FIRST_USER_HANDLE..=LAST_USER_HANDLE).contains(&low)
            || (low - FIRST_USER_HANDLE) & 1 != 0
        {
            return None;
        }
        let index = (low - FIRST_USER_HANDLE) >> 1;
        let table = read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64);
        if table == 0 {
            return None;
        }
        let (_, table_pin) =
            with_provider_allocations(|catalog| catalog.pin_containing(table, 0x18))?.ok()?;
        let result = (|| {
            let entries = read_volatile(table as *const u64);
            let count = read_volatile((table + 0x10) as *const u32) as u64;
            if entries == 0 || index >= count {
                return None;
            }
            let address = entries.checked_add(index.checked_mul(USER_HANDLE_ENTRY_SIZE)?)?;
            let (_, entry_pin) = with_provider_allocations(|catalog| {
                catalog.pin_containing(address, USER_HANDLE_ENTRY_SIZE)
            })?
            .ok()?;
            let result = (|| {
                let snapshot = read_pinned_cursor_resource(cursor, address, index);
                let identity = classify_cursor_resource(snapshot)?;
                // Pins keep allocations alive, but USER can mutate entry and resource fields.
                // A changed field or table replacement makes the observation uncertain.
                (read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64) == table
                    && read_volatile(table as *const u64) == entries
                    && read_volatile((table + 0x10) as *const u32) as u64 > index
                    && read_pinned_cursor_resource(cursor, address, index) == snapshot)
                    .then_some(identity)
            })();
            release_provider_allocation_pin_or_park(entry_pin);
            result
        })();
        release_provider_allocation_pin_or_park(table_pin);
        result
    })();
    release_provider_allocation_pin_or_park(cursor_pin);
    result
}

/// The caller holds the exact cursor and handle-entry pins.
unsafe fn read_pinned_cursor_resource(
    cursor: u64,
    entry: u64,
    index: u64,
) -> CursorResourceSnapshot {
    CursorResourceSnapshot {
        queue_cursor: cursor,
        entry_index: index,
        entry_object: read_volatile(entry as *const u64),
        entry_type: read_volatile((entry + USER_HANDLE_ENTRY_TYPE_OFF) as *const u8),
        entry_flags: read_volatile((entry + USER_HANDLE_ENTRY_FLAGS_OFF) as *const u8),
        entry_generation: read_volatile((entry + USER_HANDLE_ENTRY_GENERATION_OFF) as *const u16),
        object_handle: read_volatile((cursor + CURSOR_HEAD_HANDLE_OFF) as *const u64),
        resource_name: read_volatile((cursor + CURSOR_RESOURCE_NAME_OFF) as *const u64),
        resource_type: read_volatile((cursor + CURSOR_RESOURCE_TYPE_OFF) as *const u16),
        resource_flags: read_volatile((cursor + CURSOR_RESOURCE_FLAGS_OFF) as *const u32),
        module_atom: read_volatile((cursor + CURSOR_MODULE_ATOM_OFF) as *const u16),
    }
}

unsafe fn exact_thread_index(
    pti: u64,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: Option<u64>,
) -> Option<usize> {
    let index = thread_context_index_for_w32thread(pti)?;
    let process_index = process_context_index_for_pid(pid)?;
    (generation != 0
        && thread_ctx_pi(index) == pi
        && thread_ctx_pid(index) == pid
        && thread_ctx_generation(index) == generation
        && tid.is_none_or(|tid| thread_ctx_tid(index) == tid)
        && process_ctx_pi(process_index) == pi
        && process_ctx_pid(process_index) == pid
        && process_ctx_generation(process_index) == generation)
        .then_some(index)
}

unsafe fn sample_queue(
    pti: u64,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: Option<u64>,
    still_owner: impl FnOnce() -> bool,
) -> Option<QueueSample> {
    let index = exact_thread_index(pti, pi, pid, generation, tid)?;
    let (_, thread_pin) = with_provider_allocations(|catalog| {
        catalog.pin_containing(pti, THREADINFO_MESSAGE_QUEUE_OFF + 8)
    })?
    .ok()?;
    let queue = read_volatile((pti + THREADINFO_MESSAGE_QUEUE_OFF) as *const u64);
    let queue_pin = if queue != 0 {
        with_provider_allocations(|catalog| catalog.pin_containing(queue, CURSOR_OBJECT_OFF + 8))
            .and_then(Result::ok)
            .map(|(_, pin)| pin)
    } else {
        None
    };
    let result = queue_pin.as_ref().and_then(|_| {
        let cursor = read_volatile((queue + CURSOR_OBJECT_OFF) as *const u64);
        // Resource identity is needed for post-seal Start evidence only. Keep the
        // pre-seal queue receipt cheap while USER is creating its cursor objects.
        let resource = crate::boot_progress_sealed()
            .then(|| sample_cursor_resource(cursor))
            .flatten();
        (read_volatile((pti + THREADINFO_MESSAGE_QUEUE_OFF) as *const u64) == queue
            && read_volatile((queue + CURSOR_OBJECT_OFF) as *const u64) == cursor
            && exact_thread_index(pti, pi, pid, generation, tid) == Some(index)
            && still_owner())
        .then_some(QueueSample {
            pti,
            queue,
            cursor,
            resource,
            owner_tid: thread_ctx_tid(index),
        })
    });
    if let Some(pin) = queue_pin {
        release_provider_allocation_pin_or_park(pin);
    }
    release_provider_allocation_pin_or_park(thread_pin);
    result
}

unsafe fn sample_window_queue(
    hwnd: u64,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
) -> Option<(u64, QueueSample)> {
    if hwnd > u32::MAX as u64 {
        return None;
    }
    let low = hwnd & 0xffff;
    if !(FIRST_USER_HANDLE..=LAST_USER_HANDLE).contains(&low) || (low - FIRST_USER_HANDLE) & 1 != 0
    {
        return None;
    }
    let table = read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64);
    if table == 0 {
        return None;
    }
    // USER allocates both the table and its entry array through UserHeapAlloc, which our
    // RtlAllocateHeap provider registers. No table/entry field is read before both pins.
    let (_, table_pin) =
        with_provider_allocations(|catalog| catalog.pin_containing(table, 0x18))?.ok()?;
    let result = (|| {
        let entries = read_volatile(table as *const u64);
        let count = read_volatile((table + 0x10) as *const u32) as u64;
        let index = (low - FIRST_USER_HANDLE) >> 1;
        if entries == 0 || index >= count {
            return None;
        }
        let address = entries.checked_add(index.checked_mul(USER_HANDLE_ENTRY_SIZE)?)?;
        let (_, entry_pin) = with_provider_allocations(|catalog| {
            catalog.pin_containing(address, USER_HANDLE_ENTRY_SIZE)
        })?
        .ok()?;
        let result = (|| {
            let entry = read_pinned_window_entry(address, hwnd)?;
            if entry.address != address
                || entry.object_type != 1
                || entry.object == 0
                || entry.owner == 0
            {
                return None;
            }
            // The entry supplies THREADINFO ownership. PWND is never dereferenced.
            let sample = sample_queue(entry.owner, pi, pid, generation, Some(tid), || {
                read_volatile((WIN32K_SHARED_VADDR + SH_SAS_AHELIST) as *const u64) == table
                    && read_volatile(table as *const u64) == entries
                    && read_volatile((table + 0x10) as *const u32) as u64 > index
                    && read_pinned_window_entry(address, hwnd).is_some_and(|again| {
                        again.address == entry.address
                            && again.object == entry.object
                            && again.owner == entry.owner
                            && again.canonical == entry.canonical
                            && again.object_type == 1
                    })
            })?;
            Some((entry.canonical, sample))
        })();
        release_provider_allocation_pin_or_park(entry_pin);
        result
    })();
    release_provider_allocation_pin_or_park(table_pin);
    result
}

/// The caller holds a pin on this exact entry. Do not use the general resolver here: it
/// rereads the mutable table pointer and could follow a replacement entry array without a pin.
unsafe fn read_pinned_window_entry(address: u64, hwnd: u64) -> Option<UserHandleEntry> {
    let low = hwnd & 0xffff;
    let actual_generation =
        read_volatile((address + USER_HANDLE_ENTRY_GENERATION_OFF) as *const u16);
    let canonical = low | (u64::from(actual_generation) << 16);
    if !nt_user_callback::cursor_probe_handle_generation_matches(hwnd, canonical) {
        return None;
    }
    let object_type = read_volatile((address + USER_HANDLE_ENTRY_TYPE_OFF) as *const u8);
    if object_type == 0 {
        return None;
    }
    Some(UserHandleEntry {
        address,
        object: read_volatile(address as *const u64),
        owner: read_volatile((address + USER_HANDLE_ENTRY_OWNER_OFF) as *const u64),
        object_type,
        canonical,
    })
}

fn admit_trace() -> bool {
    let n = TRACE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    n <= 256 || n.is_power_of_two()
}

unsafe fn print_sample(
    stage: CursorProbeStage,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
    dispatch_id: u64,
    callback_id: u64,
    hwnd: u64,
    input: u64,
    result: u64,
    sample: Option<QueueSample>,
) {
    let (canonical, queue, exact) = if let Some(sample) = sample {
        (hwnd, sample.queue, hwnd != 0)
    } else {
        (0, 0, false)
    };
    crate::cursor_owner_ledger::record(CursorProbeEvent {
        key: CursorProbeKey {
            pi,
            pid,
            generation,
            tid,
            hwnd: canonical,
            queue,
            exact,
        },
        stage,
        dispatch: dispatch_id,
        callback: callback_id,
        cursor: sample.map_or(0, |sample| sample.cursor),
        value: input,
        auxiliary: result,
        pump: None,
    });
    if !admit_trace() {
        return;
    }
    print_str(b"[cursor-owner-queue] ");
    print_str(match stage {
        CursorProbeStage::HandlerGetMove => b"handler-get-move".as_slice(),
        CursorProbeStage::HandlerPeekMove => b"handler-peek-move".as_slice(),
        CursorProbeStage::CallbackIntent => b"callback-intent".as_slice(),
        CursorProbeStage::ProviderResumed => b"provider-resumed".as_slice(),
        CursorProbeStage::SetEntered => b"set-entered".as_slice(),
        CursorProbeStage::SetReturned => b"set-returned".as_slice(),
        CursorProbeStage::PumpHandler => b"pump-handler-queue".as_slice(),
        _ => b"other".as_slice(),
    });
    print_str(
        b" pi/pid/gen/tid/dispatch/callback/hwnd/input/result/pti/queue/cursor/queue-tid/valid=",
    );
    let [pti, queue, cursor, queue_tid, valid] = if let Some(sample) = sample {
        [sample.pti, sample.queue, sample.cursor, sample.owner_tid, 1]
    } else {
        [0; 5]
    };
    for value in [
        pi,
        pid,
        generation,
        tid,
        dispatch_id,
        callback_id,
        hwnd,
        input,
        result,
        pti,
        queue,
        cursor,
        queue_tid,
        valid,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b" resource-h/id/atom/flags/valid=");
    let [resource_handle, resource_id, resource_atom, resource_flags, resource_valid] = sample
        .and_then(|sample| sample.resource)
        .map_or([0; 5], |resource| {
            [
                resource.handle,
                resource.resource_id as u64,
                resource.module_atom as u64,
                resource.flags as u64,
                1,
            ]
        });
    for value in [
        resource_handle,
        resource_id,
        resource_atom,
        resource_flags,
        resource_valid,
    ] {
        print_str(b"/");
        print_hex_u64(value);
    }
    print_str(b" resource-name=");
    print_str(
        match sample
            .and_then(|sample| sample.resource)
            .map(|resource| resource.name)
        {
            Some(CursorResourceName::Arrow) => b"IDC_ARROW".as_slice(),
            Some(CursorResourceName::Wait) => b"IDC_WAIT".as_slice(),
            Some(CursorResourceName::AppStarting) => b"IDC_APPSTARTING".as_slice(),
            Some(CursorResourceName::Other(_)) => b"other".as_slice(),
            None => b"unknown".as_slice(),
        },
    );
    print_str(b"\n");
}

pub(super) unsafe fn trace_set_cursor(
    stage: CursorProbeStage,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
    dispatch_id: u64,
    input: u64,
    result: u64,
) {
    let pti = current_w32thread();
    let sample = sample_queue(pti, pi, pid, generation, Some(tid), || true);
    print_sample(
        stage,
        pi,
        pid,
        generation,
        tid,
        dispatch_id,
        0,
        0,
        input,
        result,
        sample,
    );
}

pub(super) unsafe fn trace_set_cursor_callback(
    stage: CursorProbeStage,
    context: Win32kCallbackRequestContext,
    callback_id: u32,
    hwnd: u64,
    result: u64,
) {
    let sample = sample_window_queue(
        hwnd,
        context.pi as u64,
        context.pid,
        context.generation,
        context.tid,
    );
    let (canonical, queue) =
        sample.map_or((0, None), |(canonical, queue)| (canonical, Some(queue)));
    print_sample(
        stage,
        context.pi as u64,
        context.pid,
        context.generation,
        context.tid,
        context.request_header.dispatch_id,
        callback_id as u64,
        canonical,
        hwnd,
        result,
        queue,
    );
}

/// Handler-return observation on the fixed mapped message-stage slot. The root records client
/// copyout separately, with the same dispatch identity; this does not claim delivery.
unsafe fn trace_pump_queue_state(
    ssn: u64,
    result: u64,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
    dispatch_id: u64,
) {
    if !crate::boot_progress_sealed() {
        return;
    }
    let pti = current_w32thread();
    if pti == 0 {
        return;
    }
    // Get/Peek can be hot. Keep the first post-seal owner transitions and later
    // logarithmic checkpoints without pinning several USER allocations per call.
    let n = PUMP_QUEUE_SAMPLE_COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if n > 64 && !n.is_power_of_two() {
        return;
    }
    let sample = sample_queue(pti, pi, pid, generation, Some(tid), || true);
    print_sample(
        CursorProbeStage::PumpHandler,
        pi,
        pid,
        generation,
        tid,
        dispatch_id,
        0,
        0, // No window identity: a pinned thread queue is not a hit-test result.
        ssn,
        result,
        sample,
    );
}

pub(super) unsafe fn trace_message_handler_return(
    ssn: u64,
    result: u64,
    output_length: u32,
    stage_address: u64,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
    dispatch_id: u64,
) {
    trace_message_pump_handler_return(
        ssn, result, output_length, pi, pid, generation, tid, dispatch_id,
    );
    trace_pump_queue_state(ssn, result, pi, pid, generation, tid, dispatch_id);
    if output_length != nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES {
        return;
    }
    let mut bytes = [0u8; nt_user_callback::DISPATCH_MESSAGE_OUTPUT_BYTES as usize];
    for (offset, byte) in bytes.iter_mut().enumerate() {
        *byte = read_volatile((stage_address + offset as u64) as *const u8);
    }
    let Some(mouse) =
        nt_user_callback::handler_returned_mouse_move_message(ssn, result, output_length, &bytes)
    else {
        return;
    };
    let sample = sample_window_queue(mouse.hwnd, pi, pid, generation, tid);
    let (canonical, queue) =
        sample.map_or((0, None), |(canonical, queue)| (canonical, Some(queue)));
    print_sample(
        if ssn == nt_user_callback::NTUSER_GET_MESSAGE_SSN {
            CursorProbeStage::HandlerGetMove
        } else {
            CursorProbeStage::HandlerPeekMove
        },
        pi,
        pid,
        generation,
        tid,
        dispatch_id,
        0,
        canonical,
        mouse.hwnd,
        mouse.time as u64,
        queue,
    );
}

unsafe fn trace_message_pump_handler_return(
    ssn: u64,
    result: u64,
    output_length: u32,
    pi: u64,
    pid: u64,
    generation: u64,
    tid: u64,
    dispatch_id: u64,
) {
    if !crate::boot_progress_sealed() {
        return;
    }
    crate::cursor_owner_ledger::trace_message_pump(
        CursorProbeStage::PumpHandler,
        CursorProbeKey {
            pi, pid, generation, tid,
            hwnd: 0,
            queue: 0,
            exact: false,
        },
        None,
        dispatch_id,
        ssn,
        result,
        output_length,
        None,
        false,
    );
}
