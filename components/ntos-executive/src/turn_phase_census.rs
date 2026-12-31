//! Root's turn phases and what each costs, for the periodic census.
//!
//! Only the root executor runs the service loop and receives for it, one after the other, so
//! no borrow of the clock is held across a call.

use crate::{disk_census_ticks, print_str, print_u64};
pub(crate) use nt_hosted_runtime::turn_phase_clock::TurnPhase;
use nt_hosted_runtime::turn_phase_clock::{PhaseStay, TurnPhaseClock};

static mut CLOCK: TurnPhaseClock = TurnPhaseClock::new();

pub(crate) fn enter(phase: TurnPhase) {
    enter_for(phase, 0);
}

/// `phase` begins, for the service `detail` numbers.
pub(crate) fn enter_for(phase: TurnPhase, detail: u64) {
    // SAFETY: only the service loop calls this, and the borrow ends here.
    unsafe { (*core::ptr::addr_of_mut!(CLOCK)).enter(phase, detail, disk_census_ticks()) }
}

/// The parts of maintenance whose longest stay is told apart; what comes before is part 0.
pub(crate) mod maintenance {
    pub(crate) const PROVIDER_REDRIVES: u64 = 1;
    pub(crate) const INTERRUPTS: u64 = 2;
    pub(crate) const OVERDUE_WAKES: u64 = 3;
    pub(crate) const TIMER_TICK: u64 = 4;
    pub(crate) const FINALIZE: u64 = 5;
}

/// The current phase goes on with its part `detail`.
pub(crate) fn step(detail: u64) {
    // SAFETY: as above.
    unsafe { (*core::ptr::addr_of_mut!(CLOCK)).step(detail, disk_census_ticks()) }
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
    print_longest();
}

/// The longest stays: what can hold root away from a due timer.
fn print_longest() {
    // SAFETY: as above.
    let clock = unsafe { &*core::ptr::addr_of!(CLOCK) };
    print_str(b"[census] turn-longest run running/blocked/began-Mtick/for");
    for (phase, name) in TurnPhase::ALL {
        print_stay(name, clock.longest_run(phase));
    }
    // A turn's last phase holds its receive, so a wait there is idle time. A turn never ends in
    // a service, where every wait is a nested one.
    print_str(b" block");
    print_stay("native", clock.longest_block(TurnPhase::NativeService));
    print_stay("win32k", clock.longest_block(TurnPhase::Win32kService));
    print_str(b"\n");
}

fn print_stay(name: &str, stay: PhaseStay) {
    print_str(b" ");
    print_str(name.as_bytes());
    print_str(b"=");
    print_u64(stay.running / 1_000_000);
    print_str(b"/");
    print_u64(stay.blocked / 1_000_000);
    print_str(b"/");
    print_u64(stay.began / 1_000_000);
    print_str(b"/");
    print_u64(stay.detail);
}
