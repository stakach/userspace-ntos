//! `IoCompleteRequest`'s priority boost for the thread that waits for the request (#1356).

use super::*;

static mut BOOSTS: nt_io_manager::CompletionBoosts = nt_io_manager::CompletionBoosts::new();

/// Root takes the completion of `irp` from its driver.
pub(super) unsafe fn note(irp: IrpId, increment: u8) {
    let _durable = crate::allocator::enter_durable();
    (*core::ptr::addr_of_mut!(BOOSTS)).note(irp, increment);
}

fn trace(tid: u64, increment: u8, waited: bool) {
    static COUNT: AtomicU64 = AtomicU64::new(0);
    let count = COUNT.fetch_add(1, Ordering::Relaxed) + 1;
    if count > 16 && !count.is_power_of_two() { return; }
    print_str(b"[completion-boost] n/tid/increment/waited=");
    for (index, value) in [count, tid, u64::from(increment), u64::from(waited)]
        .into_iter().enumerate()
    {
        if index != 0 { print_str(b"/"); }
        print_u64(value);
    }
    print_str(b"\n");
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
        |tid, increment| {
            let waited = crate::wake_boost::apply_if_waiting(&mut *handler, tid, increment);
            trace(tid, increment, waited);
        },
    );
}
