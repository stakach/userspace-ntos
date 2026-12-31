//! The NDIS timers, run by the driver that owns them (#1444).
//!
//! `NDIS_TIMER` is a `KTIMER` and a `KDPC`, and `NDIS_MINIPORT_TIMER` starts with the same two.
//! The WDK makes `NdisMSetTimer` a macro for `NdisSetTimer`, so one call serves both. The timer
//! function has the signature of a DPC routine and is one, in the driver's own domain.

use super::*;

const TIMER_DPC: u64 = 0x40;
/// `NDIS_MINIPORT_TIMER`: the function, its context and the adapter, for debuggers only.
const MINIPORT_TIMER_FUNCTION: u64 = 0x80;
const MINIPORT_TIMER_CONTEXT: u64 = 0x88;
const MINIPORT_TIMER_MINIPORT: u64 = 0x90;
const MINIPORT_TIMER_NEXT: u64 = 0x98;

pub(super) fn export(dll: &str, name: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("ndis.sys") {
        return None;
    }
    Some(match name {
        "NdisInitializeTimer" => initialize as *const () as u64,
        "NdisMInitializeTimer" => initialize_miniport as *const () as u64,
        "NdisSetTimer" | "NdisMSetTimer" => set as *const () as u64,
        "NdisMSetPeriodicTimer" => set_periodic as *const () as u64,
        "NdisCancelTimer" | "NdisMCancelTimer" => cancel as *const () as u64,
        _ => return None,
    })
}

/// A relative due time is negative.
fn due_in(milliseconds: u32) -> u64 {
    (i64::from(milliseconds) * -10_000) as u64
}

pub(super) extern "win64" fn initialize(timer: u64, function: u64, context: u64) {
    s_ke_initialize_timer(timer);
    s_ke_initialize_dpc(timer + TIMER_DPC, function, context);
}

pub(super) extern "win64" fn initialize_miniport(
    timer: u64, adapter: u64, function: u64, context: u64,
) {
    initialize(timer, function, context);
    for (offset, value) in [
        (MINIPORT_TIMER_FUNCTION, function),
        (MINIPORT_TIMER_CONTEXT, context),
        (MINIPORT_TIMER_MINIPORT, adapter),
        (MINIPORT_TIMER_NEXT, 0),
    ] {
        unsafe { write_unaligned((timer + offset) as *mut u64, value) };
    }
}

pub(super) extern "win64" fn set(timer: u64, milliseconds: u32) {
    s_ke_set_timer_with_period(timer, due_in(milliseconds), 0, timer + TIMER_DPC);
}

pub(super) extern "win64" fn set_periodic(timer: u64, milliseconds: u32) {
    s_ke_set_timer_with_period(timer, due_in(milliseconds), milliseconds, timer + TIMER_DPC);
}

pub(super) extern "win64" fn cancel(timer: u64, cancelled: *mut u8) {
    unsafe { *cancelled = s_ke_cancel_timer(timer) };
}
