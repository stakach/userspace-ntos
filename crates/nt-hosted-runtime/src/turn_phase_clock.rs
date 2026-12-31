//! Where the turns of the service loop spend their time.
//!
//! The loop is always in exactly one phase. A change of phase charges the time since the last
//! one to the phase that ends, so the phases add up to the whole and nothing is left out. Time
//! blocked in a receive is kept apart: another thread can have the processor then.

/// The part of a turn that is running.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum TurnPhase {
    /// Work of the root's own between two events.
    Maintenance,
    /// An event is matched with its thread.
    Admission,
    PageFault,
    /// A service of `ntdll`.
    NativeService,
    /// A service of `win32u`.
    Win32kService,
    /// What follows a service: wakes, retries, the reply and the next receive.
    ServiceTail,
    /// Any other event.
    Other,
}

impl TurnPhase {
    pub const ALL: [(Self, &'static str); 7] = [
        (Self::Maintenance, "maintenance"),
        (Self::Admission, "admission"),
        (Self::PageFault, "page-fault"),
        (Self::NativeService, "native"),
        (Self::Win32kService, "win32k"),
        (Self::ServiceTail, "tail"),
        (Self::Other, "other"),
    ];
}

/// One phase's share so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseTime {
    pub entries: u64,
    /// Ticks the loop ran.
    pub running: u64,
    /// Ticks it was blocked in a receive.
    pub blocked: u64,
}

/// One stay in a phase, from its beginning to its end.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PhaseStay {
    pub running: u64,
    pub blocked: u64,
    pub began: u64,
    /// What the phase was entered for: the number of a service, or of a step.
    pub detail: u64,
}

pub struct TurnPhaseClock {
    phase: TurnPhase,
    since: u64,
    times: [PhaseTime; TurnPhase::ALL.len()],
    stay: PhaseStay,
    longest_run: [PhaseStay; TurnPhase::ALL.len()],
    longest_block: [PhaseStay; TurnPhase::ALL.len()],
}

impl TurnPhaseClock {
    pub const fn new() -> Self {
        const NONE: PhaseTime = PhaseTime { entries: 0, running: 0, blocked: 0 };
        const NO_STAY: PhaseStay = PhaseStay { running: 0, blocked: 0, began: 0, detail: 0 };
        Self {
            phase: TurnPhase::Other,
            since: 0,
            times: [NONE; TurnPhase::ALL.len()],
            stay: NO_STAY,
            longest_run: [NO_STAY; TurnPhase::ALL.len()],
            longest_block: [NO_STAY; TurnPhase::ALL.len()],
        }
    }

    /// `phase` begins at `now`, for `detail`. The first call only starts the clock.
    pub fn enter(&mut self, phase: TurnPhase, detail: u64, now: u64) {
        self.times[phase as usize].entries += 1;
        self.stay_in(phase, detail, now);
    }

    /// The current phase goes on with its part `detail`, whose stay is measured by itself.
    pub fn step(&mut self, detail: u64, now: u64) {
        self.stay_in(self.phase, detail, now);
    }

    fn stay_in(&mut self, phase: TurnPhase, detail: u64, now: u64) {
        if self.since != 0 {
            let ended = self.phase as usize;
            let ran = now.saturating_sub(self.since);
            self.times[ended].running += ran;
            self.stay.running += ran;
            if self.stay.running > self.longest_run[ended].running {
                self.longest_run[ended] = self.stay;
            }
            if self.stay.blocked > self.longest_block[ended].blocked {
                self.longest_block[ended] = self.stay;
            }
        }
        self.phase = phase;
        self.since = now;
        self.stay = PhaseStay { running: 0, blocked: 0, began: now, detail };
    }

    /// A receive of the current phase was blocked for `ticks` and ended at `now`.
    pub fn blocked(&mut self, ticks: u64, now: u64) {
        if self.since == 0 {
            return;
        }
        let elapsed = now.saturating_sub(self.since);
        let (blocked, ran) = (ticks.min(elapsed), elapsed.saturating_sub(ticks));
        let time = &mut self.times[self.phase as usize];
        time.blocked += blocked;
        time.running += ran;
        self.stay.blocked += blocked;
        self.stay.running += ran;
        self.since = now;
    }

    /// The finished stay in `phase` that ran longest.
    pub fn longest_run(&self, phase: TurnPhase) -> PhaseStay {
        self.longest_run[phase as usize]
    }

    /// The finished stay in `phase` that was blocked longest.
    pub fn longest_block(&self, phase: TurnPhase) -> PhaseStay {
        self.longest_block[phase as usize]
    }

    pub fn time(&self, phase: TurnPhase) -> PhaseTime {
        self.times[phase as usize]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_phases_add_up_to_the_whole() {
        let mut clock = TurnPhaseClock::new();
        clock.enter(TurnPhase::Maintenance, 0, 100);
        clock.enter(TurnPhase::NativeService, 0, 130);
        clock.blocked(50, 200);
        clock.enter(TurnPhase::ServiceTail, 0, 210);
        clock.enter(TurnPhase::Maintenance, 0, 215);
        assert_eq!(
            clock.time(TurnPhase::Maintenance),
            PhaseTime { entries: 2, running: 30, blocked: 0 }
        );
        assert_eq!(
            clock.time(TurnPhase::NativeService),
            PhaseTime { entries: 1, running: 30, blocked: 50 }
        );
        assert_eq!(clock.time(TurnPhase::ServiceTail).running, 5);
        let whole: u64 = TurnPhase::ALL
            .iter()
            .map(|(phase, _)| clock.time(*phase).running + clock.time(*phase).blocked)
            .sum();
        assert_eq!(whole, 215 - 100);
    }

    #[test]
    fn nothing_is_charged_before_the_first_phase_or_twice() {
        let mut clock = TurnPhaseClock::new();
        clock.blocked(10, 50);
        clock.enter(TurnPhase::PageFault, 0, 100);
        // A wait that began before the phase counts only from its beginning.
        clock.blocked(80, 120);
        assert_eq!(
            clock.time(TurnPhase::PageFault),
            PhaseTime { entries: 1, running: 0, blocked: 20 }
        );
    }

    #[test]
    fn the_longest_stays_keep_their_beginning_and_their_service() {
        let mut clock = TurnPhaseClock::new();
        let native = TurnPhase::NativeService;
        clock.enter(native, 7, 100);
        clock.enter(TurnPhase::ServiceTail, 0, 140);
        clock.enter(native, 8, 200);
        clock.blocked(50, 260);
        clock.blocked(20, 290);
        assert_eq!(clock.longest_run(native).detail, 7, "a stay counts once it has ended");
        clock.enter(TurnPhase::ServiceTail, 0, 291);
        assert_eq!(
            clock.longest_run(native),
            PhaseStay { running: 40, blocked: 0, began: 100, detail: 7 }
        );
        assert_eq!(
            clock.longest_block(native),
            PhaseStay { running: 21, blocked: 70, began: 200, detail: 8 }
        );
        assert_eq!(clock.longest_run(TurnPhase::ServiceTail).running, 60);
    }

    #[test]
    fn a_step_is_a_stay_of_its_own_in_the_same_entry() {
        let mut clock = TurnPhaseClock::new();
        let phase = TurnPhase::Maintenance;
        clock.enter(phase, 0, 100);
        clock.step(1, 110);
        clock.step(2, 140);
        clock.enter(TurnPhase::Admission, 0, 145);
        assert_eq!(clock.time(phase), PhaseTime { entries: 1, running: 45, blocked: 0 });
        assert_eq!(
            clock.longest_run(phase),
            PhaseStay { running: 30, blocked: 0, began: 110, detail: 1 }
        );
    }

    #[test]
    fn every_phase_is_listed_at_its_own_index() {
        for (index, (phase, _)) in TurnPhase::ALL.iter().enumerate() {
            assert_eq!(*phase as usize, index);
        }
    }
}
