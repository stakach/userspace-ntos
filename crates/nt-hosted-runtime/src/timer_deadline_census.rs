//! Bounded diagnostic of the live deadline selected at a timer notification scan.
//!
//! A notification can be stale after a rearm, so this records the live selection immediately
//! before the due-work scan rather than attributing the previous programmed shot.

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TimerDeadlineSample {
    pub scans: u64,
    pub due: u64,
    /// Due observations with the immediate-work sentinel (included in due).
    pub immediate: u64,
    pub early: u64,
    pub work_units: u64,
    pub lateness_total_100ns: u64,
    pub lateness_max_100ns: u64,
    /// Idle root receives this source's shot ended, and the time they had waited.
    pub sleeps: u64,
    pub slept_ticks: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerDeadlineCensus {
    samples: [TimerDeadlineSample; Self::BUCKETS],
}

impl TimerDeadlineCensus {
    /// Bucket 0 has no live deadline; 1..=79 are the executive's source IDs.
    /// Invalid source 0 and unknown higher IDs share the bounded overflow bucket.
    pub const SOURCE_LIMIT: usize = 81;
    pub const OVERFLOW: usize = Self::SOURCE_LIMIT + 1;
    pub const BUCKETS: usize = Self::OVERFLOW + 1;

    pub const fn new() -> Self {
        Self { samples: [TimerDeadlineSample {
            scans: 0, due: 0, immediate: 0, early: 0, work_units: 0,
            lateness_total_100ns: 0, lateness_max_100ns: 0, sleeps: 0, slept_ticks: 0,
        }; Self::BUCKETS] }
    }

    pub const fn bucket(source: Option<u64>) -> usize {
        match source {
            None => 0,
            Some(source) if source != 0 && source <= Self::SOURCE_LIMIT as u64 => source as usize,
            Some(_) => Self::OVERFLOW,
        }
    }

    /// Observe the exact pre-drain selection and post-drain work units. The work count is a
    /// correlation, since one scan can service more than the selected deadline owner.
    pub fn observe(&mut self, selected: Option<(u64, u64)>, now_100ns: u64, work_units: u64) {
        let bucket = Self::bucket(selected.map(|(_, source)| source));
        let sample = &mut self.samples[bucket];
        sample.scans = sample.scans.saturating_add(1);
        sample.work_units = sample.work_units.saturating_add(work_units);
        if let Some((deadline, _)) = selected {
            if now_100ns >= deadline {
                sample.due = sample.due.saturating_add(1);
                if deadline == 0 {
                    sample.immediate = sample.immediate.saturating_add(1);
                } else {
                    let lateness = now_100ns - deadline;
                    sample.lateness_total_100ns =
                        sample.lateness_total_100ns.saturating_add(lateness);
                    sample.lateness_max_100ns = sample.lateness_max_100ns.max(lateness);
                }
            } else {
                sample.early = sample.early.saturating_add(1);
            }
        }
    }

    /// Charge an idle receive to the source of the shot that ended it.
    pub fn slept(&mut self, source: u64, ticks: u64) {
        let sample = &mut self.samples[Self::bucket(Some(source))];
        sample.sleeps = sample.sleeps.saturating_add(1);
        sample.slept_ticks = sample.slept_ticks.saturating_add(ticks);
    }

    pub const fn sample(&self, source: Option<u64>) -> TimerDeadlineSample {
        self.samples[Self::bucket(source)]
    }
}

impl Default for TimerDeadlineCensus {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_live_due_and_early_deadlines_separately() {
        let mut census = TimerDeadlineCensus::new();
        census.observe(Some((100, 6)), 130, 2);
        census.observe(Some((150, 6)), 140, 0);
        census.observe(Some((140, 6)), 140, 3);
        assert_eq!(census.sample(Some(6)), TimerDeadlineSample {
            scans: 3, due: 2, immediate: 0, early: 1, work_units: 5,
            lateness_total_100ns: 30, lateness_max_100ns: 30, ..Default::default()
        });
    }

    #[test]
    fn sleeps_are_charged_to_the_source_that_ended_them() {
        let mut census = TimerDeadlineCensus::new();
        census.slept(25, 40);
        census.slept(25, 2);
        census.slept(46, 600);
        census.slept(u64::MAX, 1);
        let sample = census.sample(Some(25));
        assert_eq!((sample.sleeps, sample.slept_ticks, sample.scans), (2, 42, 0));
        assert_eq!(census.sample(Some(46)).slept_ticks, 600);
        assert_eq!(census.sample(Some(u64::MAX)).sleeps, 1);
    }

    #[test]
    fn missing_or_unknown_source_stays_bounded() {
        let mut census = TimerDeadlineCensus::new();
        census.observe(None, 100, 0);
        census.observe(Some((80, u64::MAX)), 100, 1);
        census.observe(Some((70, 82)), 100, 2);
        census.observe(Some((90, 75)), 100, 5);
        census.observe(Some((90, 74)), 100, 4);
        census.observe(Some((90, 0)), 100, 3);
        assert_eq!(census.sample(None).scans, 1);
        assert_eq!(census.sample(None).due, 0);
        assert_eq!(census.sample(Some(24)), TimerDeadlineSample::default());
        assert_eq!(census.sample(Some(u64::MAX)).scans, 3);
        assert_eq!(census.sample(Some(82)).lateness_total_100ns, 60);
        assert_eq!(census.sample(Some(0)), census.sample(Some(82)));
        assert_eq!(census.sample(Some(74)).lateness_total_100ns, 10);
        assert_eq!(census.sample(Some(74)).work_units, 4);
        assert_eq!(census.sample(Some(75)).lateness_total_100ns, 10);
        assert_eq!(census.sample(Some(75)).work_units, 5);
    }

    #[test]
    fn immediate_registry_retry_does_not_measure_lateness_from_clock_origin() {
        let mut census = TimerDeadlineCensus::new();
        // Source 20 (registry mutation) advertised deadline zero with a pending
        // ready row in production KVM 50553389210, boot 2 at guest 440107 ms.
        // Zero is an immediate-work selector, not its original enqueue time.
        let now = 4_401_070_000;
        census.observe(Some((0, 20)), now, 1);
        // Keep finite overdue and early samples of the same owner distinct.
        census.observe(Some((now - 250, 20)), now, 2);
        census.observe(Some((now + 100, 20)), now, 0);
        let sample = census.sample(Some(20));
        assert_eq!(sample.scans, 3);
        assert_eq!(sample.due, 2, "immediate work still counts as due");
        assert_eq!(sample.immediate, 1);
        assert_eq!(sample.early, 1);
        assert_eq!(sample.work_units, 3);
        assert_eq!(sample.lateness_total_100ns, 250);
        assert_eq!(sample.lateness_max_100ns, 250);
        assert_eq!(census.sample(Some(21)), TimerDeadlineSample::default());
    }

    #[test]
    fn current_high_timer_source_ids_remain_distinct_from_the_overflow_bucket() {
        // Native DELAY_TIMER_SOURCE_* values above 28 in executive main.rs:
        // restore/abort, IRQ, section/MAP/image work, queued work, captures and
        // kernel-resumed-source 70, SYSTEM WAL batch 71, autonomous owners 72–73,
        // the two provider wait owners 74–75, the two pagefile owners 76–77, timed LPC receives 78,
        // system shutdown 79 and boosted threads 80.
        // Unassigned IDs 34 and 45 are omitted.
        let sources = [
            29, 30, 31, 32, 33, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44,
            46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61,
            62, 63, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79, 80, 81,
        ];
        let mut census = TimerDeadlineCensus::new();
        for source in sources {
            census.observe(Some((100, source)), 100 + source, source);
        }
        census.observe(Some((90, 82)), 100, 1);
        census.observe(Some((80, u64::MAX)), 100, 2);
        for source in sources {
            let sample = census.sample(Some(source));
            assert_eq!(sample.scans, 1, "live source {source} must not use overflow");
            assert_eq!(sample.due, 1);
            assert_eq!(sample.work_units, source);
            assert_eq!(sample.lateness_total_100ns, source);
            assert_eq!(sample.lateness_max_100ns, source);
        }
        let overflow = census.sample(Some(u64::MAX));
        assert_eq!(overflow.scans, 2);
        assert_eq!(overflow.lateness_total_100ns, 30);
        assert_eq!(overflow.lateness_max_100ns, 20);
        assert_eq!(census.sample(Some(28)), TimerDeadlineSample::default());
    }

    #[test]
    fn section_retry_owners_have_distinct_live_deadline_buckets() {
        // One section-metadata deadline currently covers all four retry owners. The live
        // diagnostic must keep their due scans separate before changing retry policy.
        let sources = [21, 26, 27, 28];
        let mut census = TimerDeadlineCensus::new();
        for source in sources {
            census.observe(Some((100, source)), 120, 1);
        }
        for source in sources {
            assert_eq!(census.sample(Some(source)).scans, 1, "source {source}");
            assert_eq!(census.sample(Some(source)).due, 1, "source {source}");
        }
        assert_eq!(census.sample(Some(u64::MAX)).scans, 0);
    }

    #[test]
    fn immediate_work_only_records_due_and_immediate_counts() {
        let mut census = TimerDeadlineCensus::new();
        census.observe(Some((0, 20)), 0, 2);
        census.observe(Some((0, 20)), u64::MAX, 3);
        assert_eq!(census.sample(Some(20)), TimerDeadlineSample {
            scans: 2, due: 2, immediate: 2, early: 0, work_units: 5,
            lateness_total_100ns: 0, lateness_max_100ns: 0, ..Default::default()
        });
        let sample = &mut census.samples[TimerDeadlineCensus::bucket(Some(20))];
        sample.due = u64::MAX;
        sample.immediate = u64::MAX;
        census.observe(Some((0, 20)), 100, 1);
        assert_eq!(census.sample(Some(20)).due, u64::MAX);
        assert_eq!(census.sample(Some(20)).immediate, u64::MAX);
    }

    #[test]
    fn counters_saturate_without_affecting_other_sources() {
        let mut census = TimerDeadlineCensus::new();
        census.observe(Some((1, 1)), u64::MAX, u64::MAX);
        census.observe(Some((1, 1)), 100, 5);
        assert_eq!(census.sample(Some(1)), TimerDeadlineSample {
            scans: 2, due: 2, immediate: 0, early: 0, work_units: u64::MAX,
            lateness_total_100ns: u64::MAX, lateness_max_100ns: u64::MAX - 1, ..Default::default()
        });
        assert_eq!(census.sample(Some(2)), TimerDeadlineSample::default());
    }
}
