//! `NdisMSynchronizeWithInterrupt`, run by the miniport that calls it (#1444).
//!
//! `ndis.sys` connected the interrupt and calls the miniport's interrupt routine under its lock.
//! The routine to synchronize is the miniport's own, and `ndis.sys` could not call it back while
//! it serves the miniport. So the miniport runs it itself, under that same lock.

use super::*;

/// `NDIS_MINIPORT_INTERRUPT.Reserved`: root leaves the IRQL of the interrupt here when
/// `NdisMRegisterInterrupt` has succeeded. `ndis.sys` works on its own copy of the structure.
pub(super) const SYNCHRONIZE_IRQL: u64 = 0x10;

pub(super) fn export(dll: &str, name: &str) -> Option<u64> {
    if !dll.eq_ignore_ascii_case("ndis.sys") {
        return None;
    }
    Some(match name {
        "NdisMSynchronizeWithInterrupt" => synchronize as *const () as u64,
        _ => return None,
    })
}

/// `BOOLEAN NdisMSynchronizeWithInterrupt(PNDIS_MINIPORT_INTERRUPT, PVOID, PVOID)`.
pub(super) extern "win64" fn synchronize(interrupt: u64, routine: u64, context: u64) -> u8 {
    if interrupt == 0 || routine == 0 {
        return 0;
    }
    let irql = unsafe { read_volatile((interrupt + SYNCHRONIZE_IRQL) as *const u8) };
    if irql <= DISPATCH_LEVEL {
        // No interrupt is registered with it.
        return 0;
    }
    let old_irql = unsafe { hosted_raise_irql(irql) };
    // A DPC or an interrupt routine keeps every other one from starting until it has finished, and
    // none starts while a thread holds the lock.
    let thread = unsafe { hosted_irq_lane_context() }.is_none();
    if thread {
        take_interrupt_lock_for_thread(HOSTED_INTERRUPT_OP_ACQUIRE_LIBRARY_LOCK, interrupt, old_irql);
    }
    let result = unsafe { call_hosted_pe(routine, &[context]) } as u8;
    if thread {
        give_interrupt_lock_for_thread(HOSTED_INTERRUPT_OP_RELEASE_LIBRARY_LOCK, interrupt, old_irql);
    }
    unsafe { hosted_lower_irql(old_irql) };
    result
}
