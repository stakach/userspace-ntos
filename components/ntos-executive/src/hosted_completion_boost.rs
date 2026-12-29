//! `IoCompleteRequest`'s priority boost for the thread that waits for the request (#1356).

use super::*;

static mut BOOSTS: nt_io_manager::CompletionBoosts = nt_io_manager::CompletionBoosts::new();

/// Root takes the completion of `irp` from its driver.
pub(super) unsafe fn note(irp: IrpId, increment: u8) {
    let _durable = crate::allocator::enter_durable();
    (*core::ptr::addr_of_mut!(BOOSTS)).note(irp, increment);
}

/// After the pump, which took completions while it owned the I/O manager.
pub(super) unsafe fn give() {
    let boosts = &mut *core::ptr::addr_of_mut!(BOOSTS);
    if boosts.is_empty() { return; }
    // Before the service loop there is no hosted thread to boost.
    let Ok(handler) = crate::service_sec_image::registry_live_handler_pointer() else { return; };
    let io = io_manager_mut();
    boosts.give(
        |irp| io.irp(irp).map(|record| record.requestor_tid)
            .or_else(|| io.completed_irp(irp).map(|completed| completed.requestor_tid)),
        |tid, increment| crate::wake_boost::apply_if_waiting(&mut *handler, tid, increment),
    );
}
