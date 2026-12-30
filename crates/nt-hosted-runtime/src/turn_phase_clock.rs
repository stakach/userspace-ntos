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

pub struct TurnPhaseClock {
    phase: TurnPhase,
    since: u64,
    times: [PhaseTime; TurnPhase::ALL.len()],
}

impl TurnPhaseClock {
    pub const fn new() -> Self {
        const NONE: PhaseTime = PhaseTime { entries: 0, running: 0, blocked: 0 };
        Self { phase: TurnPhase::Other, since: 0, times: [NONE; TurnPhase::ALL.len()] }
    }

    /// `phase` begins at `now`. The first call only starts the clock.
    pub fn enter(&mut self, phase: TurnPhase, now: u64) {
        if self.since != 0 {
            self.times[self.phase as usize].running += now.saturating_sub(self.since);
        }
        self.times[phase as usize].entries += 1;
        self.phase = phase;
        self.since = now;
    }

    /// A receive of the current phase was blocked for `ticks` and ended at `now`.
    pub fn blocked(&mut self, ticks: u64, now: u64) {
        if self.since == 0 {
            return;
        }
        let elapsed = now.saturating_sub(self.since);
        let time = &mut self.times[self.phase as usize];
        time.blocked += ticks.min(elapsed);
        time.running += elapsed.saturating_sub(ticks);
        self.since = now;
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
        clock.enter(TurnPhase::Maintenance, 100);
        clock.enter(TurnPhase::NativeService, 130);
        clock.blocked(50, 200);
        clock.enter(TurnPhase::ServiceTail, 210);
        clock.enter(TurnPhase::Maintenance, 215);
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
        clock.enter(TurnPhase::PageFault, 100);
        // A wait that began before the phase counts only from its beginning.
        clock.blocked(80, 120);
        assert_eq!(
            clock.time(TurnPhase::PageFault),
            PhaseTime { entries: 1, running: 0, blocked: 20 }
        );
    }

    #[test]
    fn every_phase_is_listed_at_its_own_index() {
        for (index, (phase, _)) in TurnPhase::ALL.iter().enumerate() {
            assert_eq!(*phase as usize, index);
        }
    }
}
