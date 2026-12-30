//! Root's turn phases and what each costs, for the periodic census.
//!
//! Only the root executor runs the service loop and receives for it, one after the other, so
//! no borrow of the clock is held across a call.

use crate::{disk_census_ticks, print_str, print_u64};
pub(crate) use nt_hosted_runtime::turn_phase_clock::TurnPhase;
use nt_hosted_runtime::turn_phase_clock::TurnPhaseClock;

static mut CLOCK: TurnPhaseClock = TurnPhaseClock::new();

pub(crate) fn enter(phase: TurnPhase) {
    // SAFETY: only the service loop calls this, and the borrow ends here.
    unsafe { (*core::ptr::addr_of_mut!(CLOCK)).enter(phase, disk_census_ticks()) }
}

/// A blocking receive of the root ran from `started` to `finished`.
pub(crate) fn blocked(started: u64, finished: u64) {
    // SAFETY: as above; the receive has returned.
    unsafe {
        (*core::ptr::addr_of_mut!(CLOCK)).blocked(finished.saturating_sub(started), finished)
    }
}

pub(crate) fn print() {
    print_str(b"[census] turn-phase entries/running-Mtick/blocked-Mtick");
    for (phase, name) in TurnPhase::ALL {
        // SAFETY: as above; a copy.
        let time = unsafe { (*core::ptr::addr_of!(CLOCK)).time(phase) };
        print_str(b" ");
        print_str(name.as_bytes());
        print_str(b"=");
        print_u64(time.entries);
        print_str(b"/");
        print_u64(time.running / 1_000_000);
        print_str(b"/");
        print_u64(time.blocked / 1_000_000);
    }
    print_str(b"\n");
}
