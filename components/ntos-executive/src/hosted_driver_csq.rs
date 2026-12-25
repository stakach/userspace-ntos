//! `IoCsq*` exports for hosted drivers, over [`nt_hosted_runtime::cancel_safe_queue`].

use super::*;
use nt_hosted_runtime::cancel_safe_queue::{self as csq, CsqCallbacks, CsqHost};

struct DriverCalls;

impl CsqHost for DriverCalls {
    unsafe fn call(&self, routine: u64, arguments: &[u64]) -> u64 {
        call_hosted_pe(routine, arguments)
    }

    unsafe fn exchange_cancel_routine(&self, irp: u64, routine: u64) -> u64 {
        s_io_set_cancel_routine(irp, routine)
    }

    unsafe fn release_cancel_lock(&self, irql: u8) {
        s_io_release_cancel_spin_lock(irql);
    }

    fn cancel_routine(&self) -> u64 {
        s_csq_cancel_routine as *const () as usize as u64
    }
}

/// `DRIVER_CANCEL` of every IRP in a cancel-safe queue.
extern "win64" fn s_csq_cancel_routine(_device: u64, irp: u64) {
    unsafe { csq::cancel(&DriverCalls, irp) }
}

extern "win64" fn s_io_csq_initialize(
    queue: u64, insert: u64, remove: u64, peek_next: u64,
    acquire_lock: u64, release_lock: u64, complete_canceled: u64,
) -> i32 {
    let callbacks =
        CsqCallbacks { insert, remove, peek_next, acquire_lock, release_lock, complete_canceled };
    unsafe { csq::initialize(queue, callbacks, false) }
}

extern "win64" fn s_io_csq_initialize_ex(
    queue: u64, insert: u64, remove: u64, peek_next: u64,
    acquire_lock: u64, release_lock: u64, complete_canceled: u64,
) -> i32 {
    let callbacks =
        CsqCallbacks { insert, remove, peek_next, acquire_lock, release_lock, complete_canceled };
    unsafe { csq::initialize(queue, callbacks, true) }
}

extern "win64" fn s_io_csq_insert_irp(queue: u64, irp: u64, context: u64) {
    unsafe { csq::insert(&DriverCalls, queue, irp, context, 0) };
}

extern "win64" fn s_io_csq_insert_irp_ex(
    queue: u64, irp: u64, context: u64, insert_context: u64,
) -> i32 {
    unsafe { csq::insert(&DriverCalls, queue, irp, context, insert_context) }
}

extern "win64" fn s_io_csq_remove_irp(queue: u64, context: u64) -> u64 {
    unsafe { csq::remove(&DriverCalls, queue, context) }
}

extern "win64" fn s_io_csq_remove_next_irp(queue: u64, peek_context: u64) -> u64 {
    unsafe { csq::remove_next(&DriverCalls, queue, peek_context) }
}

pub(super) fn bind(reg: &mut DriverExportRegistry) {
    let exports: [(&str, u64); 6] = [
        ("IoCsqInitialize", s_io_csq_initialize as *const () as usize as u64),
        ("IoCsqInitializeEx", s_io_csq_initialize_ex as *const () as usize as u64),
        ("IoCsqInsertIrp", s_io_csq_insert_irp as *const () as usize as u64),
        ("IoCsqInsertIrpEx", s_io_csq_insert_irp_ex as *const () as usize as u64),
        ("IoCsqRemoveIrp", s_io_csq_remove_irp as *const () as usize as u64),
        ("IoCsqRemoveNextIrp", s_io_csq_remove_next_irp as *const () as usize as u64),
    ];
    for (name, address) in exports {
        reg.bind(name, address);
    }
}
