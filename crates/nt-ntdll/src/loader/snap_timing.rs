//! Bounded wall-time accounting for a sampled runtime root import snap.

pub const MAX_TIMED_CALLS: u16 = 128;
pub const MAX_DEPENDENCY_TIMED_CALLS: u16 = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapPhase {
    Dependency,
    Descriptor,
    ForwarderDependency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DependencyPhase {
    Map,
    Prepare,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DependencyWorkReceipt {
    pub map_calls: u16,
    pub prepare_calls: u16,
    pub map_ticks: u64,
    pub prepare_ticks: u64,
    pub other_ticks: u64,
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

struct DependencyWorkTiming {
    last_tick: u64,
    active: Option<DependencyPhase>,
    error: Option<TimingError>,
    receipt: DependencyWorkReceipt,
}

impl DependencyWorkTiming {
    fn new() -> Self {
        Self {
            last_tick: 0,
            active: None,
            error: None,
            receipt: DependencyWorkReceipt {
                map_calls: 0,
                prepare_calls: 0,
                map_ticks: 0,
                prepare_ticks: 0,
                other_ticks: 0,
            },
        }
    }

    fn begin(
        &mut self,
        phase: DependencyPhase,
        scope_start: u64,
        clock: impl FnOnce() -> Option<u64>,
    ) {
        if self.active.is_some() {
            self.error = Some(TimingError::Order);
            return;
        }
        if self.receipt.map_calls + self.receipt.prepare_calls >= MAX_DEPENDENCY_TIMED_CALLS {
            self.error = Some(TimingError::Budget);
            return;
        }
        if self.advance(scope_start, clock).is_none() {
            return;
        }
        match phase {
            DependencyPhase::Map => self.receipt.map_calls += 1,
            DependencyPhase::Prepare => self.receipt.prepare_calls += 1,
        }
        self.active = Some(phase);
    }

    fn end(&mut self, phase: DependencyPhase, clock: impl FnOnce() -> Option<u64>) {
        if self.active != Some(phase) {
            self.error = Some(TimingError::Order);
            return;
        }
        let Some(ticks) = self.advance(self.last_tick, clock) else {
            return;
        };
        let total = match phase {
            DependencyPhase::Map => &mut self.receipt.map_ticks,
            DependencyPhase::Prepare => &mut self.receipt.prepare_ticks,
        };
        match total.checked_add(ticks) {
            Some(sum) => *total = sum,
            None => self.error = Some(TimingError::Envelope),
        }
        self.active = None;
    }

    fn advance(&mut self, floor: u64, clock: impl FnOnce() -> Option<u64>) -> Option<u64> {
        let floor = floor.max(self.last_tick);
        let Some(tick) = clock().filter(|&tick| tick >= floor) else {
            self.error = Some(TimingError::Clock);
            return None;
        };
        let ticks = tick - self.last_tick;
        self.last_tick = tick;
        Some(ticks)
    }

    fn close_scope(&mut self, scope_end: u64) {
        if self.error.is_some() {
            return;
        }
        if self.active.is_some() {
            self.error = Some(TimingError::Order);
        } else if scope_end < self.last_tick {
            self.error = Some(TimingError::Envelope);
        }
    }

    fn finish(mut self, dependency_ticks: u64) -> Result<DependencyWorkReceipt, TimingError> {
        if let Some(error) = self.error {
            return Err(error);
        }
        self.receipt.other_ticks = dependency_ticks
            .checked_sub(self.receipt.map_ticks)
            .and_then(|remaining| remaining.checked_sub(self.receipt.prepare_ticks))
            .ok_or(TimingError::Envelope)?;
        Ok(self.receipt)
    }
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
    dependency_work: DependencyWorkTiming,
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
            dependency_work: DependencyWorkTiming::new(),
        }
    }

    pub fn in_root_descriptor(&self) -> bool {
        self.error.is_none() && self.active == Some(SnapPhase::Descriptor)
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
        if matches!(phase, SnapPhase::Dependency | SnapPhase::ForwarderDependency) {
            self.dependency_work.close_scope(self.last_tick);
        }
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

    pub fn begin_dependency_work(
        &mut self,
        phase: DependencyPhase,
        clock: impl FnOnce() -> Option<u64>,
    ) {
        if self.can_sample_dependency_work() {
            self.dependency_work.begin(phase, self.last_tick, clock);
        }
    }

    pub fn end_dependency_work(
        &mut self,
        phase: DependencyPhase,
        clock: impl FnOnce() -> Option<u64>,
    ) {
        if self.can_sample_dependency_work() {
            self.dependency_work.end(phase, clock);
        }
    }

    fn can_sample_dependency_work(&mut self) -> bool {
        if self.error.is_some() || self.dependency_work.error.is_some() {
            return false;
        }
        if matches!(self.active, Some(SnapPhase::Dependency | SnapPhase::ForwarderDependency)) {
            return true;
        }
        self.dependency_work.error = Some(TimingError::Order);
        false
    }

    pub fn finish_with_dependency_work(
        self,
        end: Option<u64>,
    ) -> (
        Result<SnapTimingReceipt, TimingError>,
        Result<DependencyWorkReceipt, TimingError>,
    ) {
        let root = self.root_receipt(end);
        let detail = root.and_then(|receipt| self.dependency_work.finish(receipt.dependency_ticks));
        (root, detail)
    }

    pub fn finish(self, end: Option<u64>) -> Result<SnapTimingReceipt, TimingError> {
        self.root_receipt(end)
    }

    fn root_receipt(&self, end: Option<u64>) -> Result<SnapTimingReceipt, TimingError> {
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
        let mut receipt = self.receipt;
        receipt.other_ticks = elapsed
            .checked_sub(receipt.dependency_ticks)
            .and_then(|remaining| remaining.checked_sub(receipt.descriptor_ticks))
            .ok_or(TimingError::Envelope)?;
        Ok(receipt)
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

    fn dependency_span(timing: &mut SnapTiming, phase: DependencyPhase, start: u64, end: u64) {
        timing.begin_dependency_work(phase, || Some(start));
        timing.end_dependency_work(phase, || Some(end));
    }

    #[test]
    fn dependency_work_partitions_recursive_and_forwarder_work_without_changing_root_totals() {
        use DependencyPhase::{Map, Prepare};
        let mut timing = SnapTiming::new(Some(100));
        timing.begin(Dependency, || Some(110));
        dependency_span(&mut timing, Map, 112, 130);
        dependency_span(&mut timing, Prepare, 132, 140);
        dependency_span(&mut timing, Map, 150, 160);
        dependency_span(&mut timing, Prepare, 161, 171);
        timing.end(Dependency, || Some(190));
        timing.begin(Descriptor, || Some(200));
        timing.begin(ForwarderDependency, || Some(210));
        dependency_span(&mut timing, Prepare, 215, 225);
        timing.end(ForwarderDependency, || Some(230));
        timing.end(Descriptor, || Some(250));
        let (root, detail) = timing.finish_with_dependency_work(Some(260));
        assert_eq!(
            root.unwrap(),
            SnapTimingReceipt {
                dependency_calls: 1,
                descriptor_calls: 1,
                forwarder_calls: 1,
                dependency_ticks: 100,
                descriptor_ticks: 30,
                other_ticks: 30,
            }
        );
        assert_eq!(
            detail.unwrap(),
            DependencyWorkReceipt {
                map_calls: 2,
                prepare_calls: 3,
                map_ticks: 28,
                prepare_ticks: 28,
                other_ticks: 44,
            }
        );
    }

    #[test]
    fn dependency_work_reports_empty_and_equal_clock_samples() {
        use DependencyPhase::{Map, Prepare};
        let (root, detail) = SnapTiming::new(Some(10)).finish_with_dependency_work(Some(50));
        assert_eq!(root.unwrap().dependency_ticks, 0);
        assert_eq!(
            detail.unwrap(),
            DependencyWorkReceipt {
                map_calls: 0,
                prepare_calls: 0,
                map_ticks: 0,
                prepare_ticks: 0,
                other_ticks: 0,
            }
        );
        let mut timing = SnapTiming::new(Some(10));
        timing.begin(Dependency, || Some(10));
        dependency_span(&mut timing, Map, 10, 10);
        dependency_span(&mut timing, Prepare, 10, 10);
        timing.end(Dependency, || Some(10));
        let (root, detail) = timing.finish_with_dependency_work(Some(10));
        assert_eq!(root.unwrap().dependency_ticks, 0);
        assert_eq!(
            detail.unwrap(),
            DependencyWorkReceipt {
                map_calls: 1,
                prepare_calls: 1,
                map_ticks: 0,
                prepare_ticks: 0,
                other_ticks: 0,
            }
        );
    }

    #[test]
    fn dependency_work_clock_errors_do_not_refuse_outer_timing() {
        use DependencyPhase::Map;
        for start in [None, Some(10)] {
            let mut timing = SnapTiming::new(Some(1));
            timing.begin(Dependency, || Some(11));
            timing.begin_dependency_work(Map, || start);
            timing.end_dependency_work(Map, || panic!("invalid detail must not query clock"));
            timing.end(Dependency, || Some(20));
            let (root, detail) = timing.finish_with_dependency_work(Some(30));
            assert_eq!(root.unwrap().dependency_ticks, 9);
            assert_eq!(detail, Err(TimingError::Clock));
        }
        for end in [None, Some(11)] {
            let mut timing = SnapTiming::new(Some(1));
            timing.begin(Dependency, || Some(11));
            timing.begin_dependency_work(Map, || Some(12));
            timing.end_dependency_work(Map, || end);
            timing.end(Dependency, || Some(20));
            let (root, detail) = timing.finish_with_dependency_work(Some(30));
            assert_eq!(root.unwrap().dependency_ticks, 9);
            assert_eq!(detail, Err(TimingError::Clock));
        }
    }

    #[test]
    fn dependency_work_rejects_reordered_and_unclosed_calls_without_harming_root() {
        use DependencyPhase::{Map, Prepare};
        for error in 0..4 {
            let mut timing = SnapTiming::new(Some(1));
            if error == 0 {
                timing.begin_dependency_work(Map, || panic!("outside dependency scope"));
            }
            timing.begin(Dependency, || Some(11));
            if error != 0 {
                timing.begin_dependency_work(Map, || Some(12));
                match error {
                    1 => timing.begin_dependency_work(Prepare, || panic!("overlapping work")),
                    2 => timing.end_dependency_work(Prepare, || panic!("wrong work kind")),
                    _ => (),
                }
            }
            timing.end(Dependency, || Some(20));
            let (root, detail) = timing.finish_with_dependency_work(Some(30));
            assert_eq!(root.unwrap().dependency_ticks, 9);
            assert_eq!(detail, Err(TimingError::Order));
        }
    }

    #[test]
    fn dependency_work_refuses_crossing_one_parent_even_when_total_would_fit() {
        use DependencyPhase::Map;
        let mut timing = SnapTiming::new(Some(1));
        timing.begin(Dependency, || Some(5));
        dependency_span(&mut timing, Map, 7, 19);
        timing.end(Dependency, || Some(18));
        span(&mut timing, Dependency, 30, 100);
        let (root, detail) = timing.finish_with_dependency_work(Some(110));
        assert_eq!(root.unwrap().dependency_ticks, 83);
        assert_eq!(detail, Err(TimingError::Envelope));
    }

    #[test]
    fn dependency_work_budget_is_independent_and_rejects_partial_totals() {
        use DependencyPhase::Map;
        for exhaust in [false, true] {
            let mut timing = SnapTiming::new(Some(1));
            timing.begin(Dependency, || Some(2));
            for _ in 0..MAX_DEPENDENCY_TIMED_CALLS {
                dependency_span(&mut timing, Map, 2, 2);
            }
            if exhaust {
                timing.begin_dependency_work(Map, || panic!("detail budget exhausted"));
                timing.end_dependency_work(Map, || panic!("invalid detail must not query clock"));
            }
            timing.end(Dependency, || Some(3));
            span(&mut timing, Descriptor, 4, 5);
            let (root, detail) = timing.finish_with_dependency_work(Some(6));
            let root = root.unwrap();
            assert_eq!((root.dependency_calls, root.descriptor_calls), (1, 1));
            if exhaust {
                assert_eq!(detail, Err(TimingError::Budget));
            } else {
                let detail = detail.unwrap();
                assert_eq!(
                    (detail.map_calls, detail.other_ticks),
                    (MAX_DEPENDENCY_TIMED_CALLS, 1)
                );
            }
        }
    }

    #[test]
    fn dependency_work_is_never_reported_when_outer_envelope_is_invalid() {
        use DependencyPhase::Map;
        let mut timing = SnapTiming::new(Some(1));
        timing.begin(Dependency, || Some(2));
        dependency_span(&mut timing, Map, 3, 4);
        timing.end(Dependency, || Some(5));
        let (root, detail) = timing.finish_with_dependency_work(Some(4));
        assert_eq!(root, Err(TimingError::Envelope));
        assert_eq!(detail, Err(TimingError::Envelope));
    }
}
