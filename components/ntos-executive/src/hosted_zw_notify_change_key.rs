//! `ZwNotifyChangeKey` for hosted drivers: a change of a key queues the driver's work item.
//!
//! A kernel-mode caller passes a `WORK_QUEUE_ITEM` in place of an APC routine and the queue it
//! goes to in place of the APC's context. Root keeps the request with those of `NtNotifyChangeKey`
//! and puts the item into the driver's own ring when the key changes.

use super::*;
use nt_process::native_handle::{NativeHandleCaller, NativeHandleScope};

const KEY_NOTIFY: u32 = 0x0010;
/// `WORK_QUEUE_ITEM.WorkerRoutine`, followed by its parameter.
const WORK_ITEM_ROUTINE: u64 = 0x10;

/// What a driver gets when its key changes.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct ChangeItem {
    work_item: u64,
    routine: u64,
    parameter: u64,
    /// The driver's IO_STATUS_BLOCK; zero when it is gone with the call that armed the request.
    iosb: u64,
}

/// `NTSTATUS ZwNotifyChangeKey(HANDLE, HANDLE Event, PIO_APC_ROUTINE, PVOID, PIO_STATUS_BLOCK,
/// ULONG CompletionFilter, BOOLEAN WatchTree, PVOID Buffer, ULONG, BOOLEAN Asynchronous)`.
#[allow(clippy::too_many_arguments)]
unsafe extern "win64" fn notify_change_key(
    key: u64, event: u64, work_item: u64, _queue: u64, iosb: u64,
    filter: u32, watch_tree: u8, _buffer: u64, _length: u32, asynchronous: u8,
) -> i32 {
    if iosb == 0 {
        return STATUS_ACCESS_VIOLATION;
    }
    if event != 0 || work_item == 0 || asynchronous == 0 {
        // No driver here waits for a key, with an event or in the call.
        return STATUS_NOT_SUPPORTED;
    }
    let [routine, parameter] =
        read_unaligned((work_item + WORK_ITEM_ROUTINE) as *const [u64; 2]);
    write_unaligned(iosb as *mut u32, STATUS_PENDING as u32);
    // The status is written when the item is queued, long after a block on this stack is gone.
    let on_stack = current_component_stack().is_some_and(|stack| stack.contains(&iosb));
    let item = ChangeItem {
        work_item, routine, parameter, iosb: if on_stack { 0 } else { iosb },
    };
    let _guard = component_device_reply_lock();
    let place = hosted_lane_window::component_arg() + HOSTED_REGISTRY_ARG_DATA_OFF;
    write_volatile(place as *mut ChangeItem, item);
    hosted_registry_broker_call(
        HOSTED_REGISTRY_OP_NOTIFY_CHANGE, key, u64::from(filter), u64::from(watch_tree != 0),
    ).0
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    reg.bind("ZwNotifyChangeKey", notify_change_key as *const () as usize as u64);
}

// --- in the executive ---

/// The table and the value that name one open of a key, whoever closes it.
pub(super) unsafe fn key_body(caller: NativeHandleCaller, handle: u64) -> Option<(nt_process::ProcessId, u64)> {
    crate::with_provider_process_manager(|pm| pm.decode_native_handle(caller, handle))
        .ok()
        .and_then(|scope| match scope {
            NativeHandleScope::Table { owner, handle, .. } => Some((owner, u64::from(handle))),
            _ => None,
        })
}

pub(super) unsafe fn service(
    (index, inst): (usize, DriverInstance),
    caller: NativeHandleCaller,
    arg: u64,
    handle: u64,
    filter: u64,
    watch_tree: u64,
) -> i32 {
    let item = read_volatile((arg + HOSTED_REGISTRY_ARG_DATA_OFF) as *const ChangeItem);
    let (Ok(filter), Some(domain)) = (u32::try_from(filter), instance_domain_identity(inst)) else {
        return STATUS_INVALID_PARAMETER;
    };
    if item.routine == 0 {
        return STATUS_INVALID_PARAMETER;
    }
    let slot = match driver_registry_handle_slot(caller, handle, KEY_NOTIFY) {
        Ok(slot) => slot,
        Err(status) => return status,
    };
    let Some(body) = key_body(caller, handle) else { return STATUS_INVALID_HANDLE };
    let watcher = DriverKeyWatcher { index, domain, item };
    let (path, watch_tree) = (slot.target.path(), watch_tree != 0);
    (match driver_registry_live_handler() {
        Ok(handler) => {
            handler.watch_key_for_driver(body, path.as_str(), filter, watch_tree, watcher)
        }
        Err(_) => crate::registry_mutation_work::queue_driver_watch(
            body, path.as_str(), filter, watch_tree, watcher),
    }) as i32
}

/// The driver of a request and what it gets.
#[derive(Clone, Copy)]
pub(crate) struct DriverKeyWatcher {
    index: usize,
    domain: HostedDomainIdentity,
    item: ChangeItem,
}

impl DriverKeyWatcher {
    /// The request ended with `status`: tell the driver, if it is still the one that asked.
    pub(crate) unsafe fn deliver(self, status: u32) {
        let Some(inst) = instance(self.index).filter(|inst| {
            !inst.faulted && inst.exec_shared_va != 0
                && instance_domain_identity(*inst) == Some(self.domain)
        }) else { return };
        let ChangeItem { work_item, routine, parameter, iosb } = self.item;
        if iosb != 0 {
            if let Some(view) = component_to_exec_va_for_instance(self.index, inst, iosb, 16) {
                write_unaligned(view as *mut [u64; 2], [u64::from(status), 0]);
            }
        }
        // A full ring is counted there, and root's pass then fails the driver.
        let _ = publish_work_item(
            inst.exec_shared_va, HOSTED_WORK_QUEUE_KIND_EX, work_item, routine, parameter, 0,
        );
        // Root's next pass provides the worker; it must not wait for an unrelated event.
        crate::timer_deadline::expedite_queued_work_receive_poll(monotonic_time_100ns());
    }
}
