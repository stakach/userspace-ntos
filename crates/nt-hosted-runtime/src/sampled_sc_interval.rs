//! Value-only evidence for consecutive sampled scheduling contexts.
//!
//! The interval records the calibrated read windows and the separate deltas of
//! the sampled contexts. It does not attribute work to a loader thread or imply
//! that a process had no other runnable contexts between the two scans.

use crate::SetupOwnerIdentity;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampledScObservation {
    pub process: SetupOwnerIdentity,
    pub signature: u64,
    pub count: u64,
    pub start_100ns: Option<u64>,
    pub end_100ns: Option<u64>,
    pub bound_us: u64,
    pub donated_us: u64,
    pub failures: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SampledScInterval {
    pub process: SetupOwnerIdentity,
    pub signature: u64,
    pub count: u64,
    pub previous_start_100ns: u64,
    pub previous_end_100ns: u64,
    pub start_100ns: u64,
    pub end_100ns: u64,
    pub bound_us: u64,
    pub donated_us: u64,
}

/// A context contribution to a scan signature, including its exact thread lifetime.
/// The scan XORs these contributions and records the number of contexts separately.
pub fn sampled_sc_context_signature(
    tid: u64,
    thread_generation: u64,
    sched_context: u64,
    badge: u64,
) -> u64 {
    // Mix the fields as one tuple before the per-context contributions are XORed.
    // Independent field hashes would lose the association between thread and lifetime.
    let mix = |mut value: u64| {
        value ^= value >> 30;
        value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value ^= value >> 27;
        value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    };
    let thread = mix(tid ^ 0x9e37_79b9_7f4a_7c15);
    let lifetime = mix(thread ^ thread_generation);
    let context = mix(lifetime ^ sched_context);
    mix(context ^ badge)
}

/// Pair only consecutive observations; refusal yields no runtime receipt.
pub fn sampled_sc_interval(
    previous: SampledScObservation,
    current: SampledScObservation,
) -> Option<SampledScInterval> {
    if previous.process != current.process
        || current.process.pid == 0
        || current.process.generation == 0
        || previous.signature != current.signature
        || previous.count != current.count
        || current.count == 0
        || previous.failures != 0
        || current.failures != 0
    {
        return None;
    }
    let previous_start = previous.start_100ns?;
    let previous_end = previous.end_100ns?;
    let start = current.start_100ns?;
    let end = current.end_100ns?;
    if previous_start > previous_end || previous_end > start || start > end {
        return None;
    }
    Some(SampledScInterval {
        process: current.process,
        signature: current.signature,
        count: current.count,
        previous_start_100ns: previous_start,
        previous_end_100ns: previous_end,
        start_100ns: start,
        end_100ns: end,
        bound_us: current.bound_us.checked_sub(previous.bound_us)?,
        donated_us: current.donated_us.checked_sub(previous.donated_us)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROCESS: SetupOwnerIdentity = SetupOwnerIdentity {
        process_index: 17,
        pid: 356,
        generation: 12,
    };
    const PREVIOUS: SampledScObservation = SampledScObservation {
        process: PROCESS,
        signature: 0x1234,
        count: 2,
        start_100ns: Some(100_000),
        end_100ns: Some(100_100),
        bound_us: 110,
        donated_us: 220,
        failures: 0,
    };
    const CURRENT: SampledScObservation = SampledScObservation {
        start_100ns: Some(200_000),
        end_100ns: Some(200_100),
        bound_us: 141,
        donated_us: 227,
        ..PREVIOUS
    };

    #[test]
    fn matching_sampled_contexts_preserve_both_read_windows_and_separate_deltas() {
        assert_eq!(
            sampled_sc_interval(PREVIOUS, CURRENT),
            Some(SampledScInterval {
                process: PROCESS,
                signature: PREVIOUS.signature,
                count: PREVIOUS.count,
                previous_start_100ns: 100_000,
                previous_end_100ns: 100_100,
                start_100ns: 200_000,
                end_100ns: 200_100,
                bound_us: 31,
                donated_us: 7,
            })
        );
    }

    #[test]
    fn process_index_pid_and_generation_must_each_match() {
        for process in [
            SetupOwnerIdentity { process_index: 18, ..PROCESS },
            SetupOwnerIdentity { pid: 357, ..PROCESS },
            SetupOwnerIdentity { generation: 13, ..PROCESS },
        ] {
            assert_eq!(
                sampled_sc_interval(PREVIOUS, SampledScObservation { process, ..CURRENT }),
                None
            );
        }
    }

    #[test]
    fn absent_process_identity_is_not_a_sample() {
        for process in [
            SetupOwnerIdentity { pid: 0, ..PROCESS },
            SetupOwnerIdentity { generation: 0, ..PROCESS },
        ] {
            assert_eq!(
                sampled_sc_interval(
                    SampledScObservation { process, ..PREVIOUS },
                    SampledScObservation { process, ..CURRENT },
                ),
                None
            );
        }
    }

    #[test]
    fn reused_thread_or_context_changes_the_signature_contribution() {
        let first = sampled_sc_context_signature(49, 11, 90, 7);
        assert_eq!(first, sampled_sc_context_signature(49, 11, 90, 7));
        assert_ne!(first, sampled_sc_context_signature(49, 12, 90, 7));
        assert_ne!(first, sampled_sc_context_signature(50, 11, 90, 7));
        assert_ne!(first, sampled_sc_context_signature(49, 11, 91, 7));
        assert_ne!(first, sampled_sc_context_signature(49, 11, 90, 8));
        let second = sampled_sc_context_signature(50, 3, 92, 8);
        assert_ne!(first ^ second, sampled_sc_context_signature(49, 12, 90, 7) ^ second);
    }

    #[test]
    fn changed_or_empty_context_set_cannot_produce_a_delta() {
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation {
                signature: 0x5678, ..CURRENT
            }),
            None
        );
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation { count: 3, ..CURRENT }),
            None
        );
        assert_eq!(
            sampled_sc_interval(
                SampledScObservation { count: 0, ..PREVIOUS },
                SampledScObservation { count: 0, ..CURRENT },
            ),
            None
        );
    }

    #[test]
    fn either_failed_read_leaves_the_interval_unclassified() {
        assert_eq!(
            sampled_sc_interval(SampledScObservation { failures: 1, ..PREVIOUS }, CURRENT),
            None
        );
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation { failures: 1, ..CURRENT }),
            None
        );
    }

    #[test]
    fn each_missing_calibrated_timestamp_refuses_the_pair() {
        for previous in [
            SampledScObservation { start_100ns: None, ..PREVIOUS },
            SampledScObservation { end_100ns: None, ..PREVIOUS },
        ] {
            assert_eq!(sampled_sc_interval(previous, CURRENT), None);
        }
        for current in [
            SampledScObservation { start_100ns: None, ..CURRENT },
            SampledScObservation { end_100ns: None, ..CURRENT },
        ] {
            assert_eq!(sampled_sc_interval(PREVIOUS, current), None);
        }
    }

    #[test]
    fn reversed_or_overlapping_scan_windows_refuse_the_pair() {
        assert_eq!(
            sampled_sc_interval(
                SampledScObservation { end_100ns: Some(99_999), ..PREVIOUS },
                CURRENT,
            ),
            None
        );
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation {
                end_100ns: Some(199_999), ..CURRENT
            }),
            None
        );
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation {
                start_100ns: Some(100_099), ..CURRENT
            }),
            None
        );
    }

    #[test]
    fn either_regressing_counter_refuses_the_pair() {
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation {
                bound_us: PREVIOUS.bound_us - 1, ..CURRENT
            }),
            None
        );
        assert_eq!(
            sampled_sc_interval(PREVIOUS, SampledScObservation {
                donated_us: PREVIOUS.donated_us - 1, ..CURRENT
            }),
            None
        );
    }

    #[test]
    fn zero_duration_scans_and_equal_boundary_timestamps_are_valid() {
        let previous = SampledScObservation { end_100ns: Some(100_000), ..PREVIOUS };
        let current = SampledScObservation {
            start_100ns: Some(100_000),
            end_100ns: Some(100_000),
            bound_us: previous.bound_us,
            donated_us: previous.donated_us,
            ..CURRENT
        };
        let receipt = sampled_sc_interval(previous, current).unwrap();
        assert_eq!(receipt.previous_start_100ns, receipt.previous_end_100ns);
        assert_eq!(receipt.previous_end_100ns, receipt.start_100ns);
        assert_eq!(receipt.start_100ns, receipt.end_100ns);
        assert_eq!((receipt.bound_us, receipt.donated_us), (0, 0));
    }

    #[test]
    fn zero_signature_is_a_value_when_two_nonempty_context_sets_match() {
        let previous = SampledScObservation { signature: 0, ..PREVIOUS };
        let current = SampledScObservation { signature: 0, ..CURRENT };
        let receipt = sampled_sc_interval(previous, current).unwrap();
        assert_eq!(receipt.signature, 0);
        assert_eq!(receipt.count, 2);
    }
}
