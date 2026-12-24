//! Bounded wall-time accounting for a sampled runtime root import snap.

pub const MAX_TIMED_CALLS: u16 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapPhase {
    Dependency,
    Descriptor,
    ForwarderDependency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimingError {
    Clock,
    Order,
    Budget,
    Envelope,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SnapTimingReceipt {
    pub dependency_calls: u16,
    pub descriptor_calls: u16,
    pub forwarder_calls: u16,
    pub dependency_ticks: u64,
    pub descriptor_ticks: u64,
    pub other_ticks: u64,
}

/// A root snap has one active interval, which a forwarder dependency can temporarily interrupt.
/// Advancing the clock at these boundaries partitions the measured work without double counting.
pub struct SnapTiming {
    start: u64,
    last_tick: u64,
    active: Option<SnapPhase>,
    error: Option<TimingError>,
    timed_calls: u16,
    receipt: SnapTimingReceipt,
}

impl SnapTiming {
    pub fn new(start: Option<u64>) -> Self {
        Self {
            start: start.unwrap_or(0),
            last_tick: start.unwrap_or(0),
            active: None,
            error: start.is_none().then_some(TimingError::Clock),
            timed_calls: 0,
            receipt: SnapTimingReceipt {
                dependency_calls: 0,
                descriptor_calls: 0,
                forwarder_calls: 0,
                dependency_ticks: 0,
                descriptor_ticks: 0,
                other_ticks: 0,
            },
        }
    }

    pub fn begin(&mut self, phase: SnapPhase, clock: impl FnOnce() -> Option<u64>) {
        if self.error.is_some() {
            return;
        }
        let valid = matches!(
            (self.active, phase),
            (None, SnapPhase::Dependency | SnapPhase::Descriptor)
                | (Some(SnapPhase::Descriptor), SnapPhase::ForwarderDependency)
        );
        if !valid {
            self.error = Some(TimingError::Order);
            return;
        }
        if self.timed_calls >= MAX_TIMED_CALLS {
            self.error = Some(TimingError::Budget);
            return;
        }
        let Some(ticks) = self.advance(clock) else {
            return;
        };
        if phase == SnapPhase::ForwarderDependency {
            // Close the descriptor's exclusive span until the dependency subtree returns.
            self.account(SnapPhase::Descriptor, ticks);
        }
        self.timed_calls += 1;
        match phase {
            SnapPhase::Dependency => self.receipt.dependency_calls += 1,
            SnapPhase::Descriptor => self.receipt.descriptor_calls += 1,
            SnapPhase::ForwarderDependency => self.receipt.forwarder_calls += 1,
        }
        self.active = Some(phase);
    }

    pub fn end(&mut self, phase: SnapPhase, clock: impl FnOnce() -> Option<u64>) {
        if self.error.is_some() {
            return;
        }
        if self.active != Some(phase) {
            self.error = Some(TimingError::Order);
            return;
        }
        let Some(ticks) = self.advance(clock) else {
            return;
        };
        self.account(phase, ticks);
        self.active = match phase {
            SnapPhase::ForwarderDependency => Some(SnapPhase::Descriptor),
            SnapPhase::Dependency | SnapPhase::Descriptor => None,
        };
    }

    fn advance(&mut self, clock: impl FnOnce() -> Option<u64>) -> Option<u64> {
        let Some(tick) = clock() else {
            self.error = Some(TimingError::Clock);
            return None;
        };
        let Some(ticks) = tick.checked_sub(self.last_tick) else {
            self.error = Some(TimingError::Clock);
            return None;
        };
        self.last_tick = tick;
        Some(ticks)
    }

    fn account(&mut self, phase: SnapPhase, ticks: u64) {
        let total = match phase {
            SnapPhase::Descriptor => &mut self.receipt.descriptor_ticks,
            SnapPhase::Dependency | SnapPhase::ForwarderDependency => {
                &mut self.receipt.dependency_ticks
            }
        };
        match total.checked_add(ticks) {
            Some(sum) => *total = sum,
            None => self.error = Some(TimingError::Envelope),
        }
    }

    pub fn finish(mut self, end: Option<u64>) -> Result<SnapTimingReceipt, TimingError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        if self.active.is_some() {
            return Err(TimingError::Order);
        }
        let end = end
            .filter(|&tick| tick >= self.last_tick)
            .ok_or(TimingError::Envelope)?;
        let elapsed = end.checked_sub(self.start).ok_or(TimingError::Envelope)?;
        self.receipt.other_ticks = elapsed
            .checked_sub(self.receipt.dependency_ticks)
            .and_then(|remaining| remaining.checked_sub(self.receipt.descriptor_ticks))
            .ok_or(TimingError::Envelope)?;
        Ok(self.receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use SnapPhase::*;

    fn span(timing: &mut SnapTiming, phase: SnapPhase, start: u64, end: u64) {
        timing.begin(phase, || Some(start));
        timing.end(phase, || Some(end));
    }

    #[test]
    fn partitions_direct_dependency_and_descriptor_with_nested_forwarder() {
        let mut timing = SnapTiming::new(Some(100));
        span(&mut timing, Dependency, 110, 140);
        timing.begin(Descriptor, || Some(150));
        span(&mut timing, ForwarderDependency, 160, 180);
        span(&mut timing, ForwarderDependency, 190, 200);
        timing.end(Descriptor, || Some(220));
        span(&mut timing, Descriptor, 240, 260);
        assert_eq!(
            timing.finish(Some(300)),
            Ok(SnapTimingReceipt {
                dependency_calls: 1,
                descriptor_calls: 2,
                forwarder_calls: 2,
                dependency_ticks: 60,
                descriptor_ticks: 60,
                other_ticks: 80,
            })
        );
    }

    #[test]
    fn permits_empty_and_equal_tick_intervals() {
        let timing = SnapTiming::new(Some(0));
        assert_eq!(
            timing.finish(Some(12)),
            Ok(SnapTimingReceipt {
                dependency_calls: 0,
                descriptor_calls: 0,
                forwarder_calls: 0,
                dependency_ticks: 0,
                descriptor_ticks: 0,
                other_ticks: 12,
            })
        );
        let mut timing = SnapTiming::new(Some(10));
        timing.begin(Descriptor, || Some(10));
        span(&mut timing, ForwarderDependency, 10, 10);
        timing.end(Descriptor, || Some(10));
        assert_eq!(
            timing.finish(Some(10)),
            Ok(SnapTimingReceipt {
                dependency_calls: 0,
                descriptor_calls: 1,
                forwarder_calls: 1,
                dependency_ticks: 0,
                descriptor_ticks: 0,
                other_ticks: 0,
            })
        );
    }

    #[test]
    fn accepts_exact_budget_and_stops_clock_queries_after_exhaustion() {
        let mut timing = SnapTiming::new(Some(0));
        for _ in 0..MAX_TIMED_CALLS {
            span(&mut timing, Descriptor, 1, 1);
        }
        assert_eq!(
            timing.finish(Some(2)).unwrap().descriptor_calls,
            MAX_TIMED_CALLS
        );
        let mut timing = SnapTiming::new(Some(0));
        for _ in 0..MAX_TIMED_CALLS {
            span(&mut timing, Dependency, 1, 1);
        }
        timing.begin(Descriptor, || panic!("clock budget exhausted"));
        timing.end(Descriptor, || panic!("invalid ledger must not query clock"));
        assert_eq!(timing.finish(Some(2)), Err(TimingError::Budget));
    }

    #[test]
    fn refuses_nonmonotonic_or_missing_clock_and_never_queries_again() {
        for start in [None, Some(9)] {
            let mut timing = SnapTiming::new(Some(10));
            timing.begin(Dependency, || start);
            timing.end(Dependency, || panic!("invalid ledger must not query clock"));
            assert_eq!(timing.finish(Some(20)), Err(TimingError::Clock));
        }
        let mut timing = SnapTiming::new(None);
        timing.begin(Dependency, || panic!("missing outer clock"));
        assert_eq!(timing.finish(Some(20)), Err(TimingError::Clock));
        let mut timing = SnapTiming::new(Some(10));
        timing.begin(Descriptor, || Some(15));
        timing.end(Descriptor, || None);
        assert_eq!(timing.finish(Some(20)), Err(TimingError::Clock));
    }

    #[test]
    fn refuses_invalid_nesting_and_unclosed_calls() {
        for phase in [ForwarderDependency, Dependency, Descriptor] {
            let mut timing = SnapTiming::new(Some(10));
            if phase != ForwarderDependency {
                timing.begin(Descriptor, || Some(11));
            }
            timing.begin(phase, || panic!("invalid transition must not query clock"));
            assert_eq!(timing.finish(Some(20)), Err(TimingError::Order));
        }
        let mut timing = SnapTiming::new(Some(10));
        timing.begin(Descriptor, || Some(11));
        timing.begin(ForwarderDependency, || Some(12));
        timing.end(Descriptor, || {
            panic!("out-of-order close must not query clock")
        });
        assert_eq!(timing.finish(Some(20)), Err(TimingError::Order));
        let mut timing = SnapTiming::new(Some(10));
        timing.begin(Dependency, || Some(11));
        assert_eq!(timing.finish(Some(20)), Err(TimingError::Order));
    }

    #[test]
    fn refuses_end_outside_envelope_and_preserves_large_valid_ticks() {
        let mut timing = SnapTiming::new(Some(0));
        span(&mut timing, Descriptor, 1, 10);
        assert_eq!(timing.finish(Some(9)), Err(TimingError::Envelope));
        assert_eq!(
            SnapTiming::new(Some(1)).finish(None),
            Err(TimingError::Envelope)
        );
        let mut timing = SnapTiming::new(Some(0));
        span(&mut timing, Dependency, 0, u64::MAX - 1);
        span(&mut timing, Descriptor, u64::MAX - 1, u64::MAX);
        assert_eq!(
            timing.finish(Some(u64::MAX)),
            Ok(SnapTimingReceipt {
                dependency_calls: 1,
                descriptor_calls: 1,
                forwarder_calls: 0,
                dependency_ticks: u64::MAX - 1,
                descriptor_ticks: 1,
                other_ticks: 0,
            })
        );
    }
}
