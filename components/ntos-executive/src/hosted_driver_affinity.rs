//! `KeSetSystemAffinityThread` and its Ex form for hosted driver threads.
//!
//! The caller waits for its Reply while the root moves its scheduling context, so it resumes on
//! the processor it asked for.

use super::*;
use crate::thread_sched_context::GUEST_SCHED_CONTROL_CORE as HOME;
use nt_kernel_exec::system_affinity::SystemAffinity;

pub(super) const LABEL: u64 = 0x7F4;
const INVALID_AFFINITY_SET: u64 = 0x3;

/// A thread that is away from its user affinity.
struct Row {
    instance: usize,
    domain: HostedDomainIdentity,
    thread_handle: u64,
    tcb: u64,
    affinity: SystemAffinity,
}

static mut ROWS: Vec<Row> = Vec::new();

fn rows() -> &'static mut Vec<Row> {
    // Every caller runs on the serialized root owner.
    unsafe { &mut *core::ptr::addr_of_mut!(ROWS) }
}

fn is_live(row: &Row) -> bool {
    let tables = unsafe { (&*core::ptr::addr_of!(HOSTED_DRIVER_THREAD_TABLES)).as_ref() };
    instance(row.instance).and_then(instance_domain_identity) == Some(row.domain)
        && tables
            .and_then(|tables| tables.get(row.instance))
            .is_some_and(|table| table.live_caller(row.thread_handle, row.tcb).is_some())
}

/// Change the calling thread's system affinity and return the previous one.
pub(crate) fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    mask: u64,
    badge: u64,
    reply: u64,
) -> (i32, u64) {
    let Some((instance, inst)) = instance_for_pump_channel(ch, reply) else {
        return (STATUS_ACCESS_DENIED, 0);
    };
    let (Some(caller), Some(domain)) =
        (hosted_driver_caller(instance, inst, badge), instance_domain_identity(inst))
    else {
        return (STATUS_ACCESS_DENIED, 0);
    };
    let (tcb, sched_context) = caller
        .runtime
        .map_or((inst.tcb, inst.sched_context), |runtime| (runtime.tcb, runtime.sched_context));
    let thread_handle = caller.thread_handle;
    rows().retain(is_live);
    let index = rows().iter().position(|row| {
        row.instance == instance && row.thread_handle == thread_handle && row.tcb == tcb
    });
    let current =
        index.map_or(SystemAffinity::unrestricted(HOME), |index| rows()[index].affinity);
    let active = hosted_driver_processor_mask::query_active_processors();
    let Some(next) = current.request(mask, active, HOME) else {
        return (STATUS_INVALID_PARAMETER, 0);
    };
    if index.is_none() && rows().try_reserve(1).is_err() {
        return (STATUS_INSUFFICIENT_RESOURCES, 0);
    }
    if next.processor != current.processor
        && unsafe {
            crate::thread_sched_context::move_sched_context(sched_context, next.processor)
        }
        .is_err()
    {
        return (STATUS_UNSUCCESSFUL, 0);
    }
    match index {
        Some(index) if next.mask == 0 => {
            rows().swap_remove(index);
        }
        Some(index) => rows()[index].affinity = next,
        None if next.mask == 0 => {}
        None => rows().push(Row { instance, domain, thread_handle, tcb, affinity: next }),
    }
    (STATUS_SUCCESS, current.mask)
}

fn request(mask: u64) -> u64 {
    let (_, status, previous, _, _) = unsafe { call_on4((LABEL << 12) | 1, mask, 0, 0, 0) };
    if status as u32 as i32 != STATUS_SUCCESS {
        s_ke_bug_check_ex(INVALID_AFFINITY_SET, mask, status, 0, 0);
    }
    previous
}

/// `KAFFINITY KeSetSystemAffinityThreadEx(KAFFINITY)`.
extern "win64" fn set_system_affinity_thread_ex(mask: u64) -> u64 {
    if mask == 0 {
        s_ke_bug_check_ex(INVALID_AFFINITY_SET, mask, 0, 0, 0);
    }
    request(mask)
}

/// `VOID KeRevertToUserAffinityThreadEx(KAFFINITY)`, with the value the matching set returned.
extern "win64" fn revert_to_user_affinity_thread_ex(mask: u64) {
    request(mask);
}

/// `VOID KeSetSystemAffinityThread(KAFFINITY)`.
extern "win64" fn set_system_affinity_thread(mask: u64) {
    set_system_affinity_thread_ex(mask);
}

/// `VOID KeRevertToUserAffinityThread(VOID)`.
extern "win64" fn revert_to_user_affinity_thread() {
    request(0);
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind(
        "KeSetSystemAffinityThread",
        set_system_affinity_thread as *const () as usize as u64,
    );
    reg.bind(
        "KeRevertToUserAffinityThread",
        revert_to_user_affinity_thread as *const () as usize as u64,
    );
    reg.bind(
        "KeSetSystemAffinityThreadEx",
        set_system_affinity_thread_ex as *const () as usize as u64,
    );
    reg.bind(
        "KeRevertToUserAffinityThreadEx",
        revert_to_user_affinity_thread_ex as *const () as usize as u64,
    );
}
