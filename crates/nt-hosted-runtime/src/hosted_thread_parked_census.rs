//! Pure per-owner hosted-thread census for the native wait-parked owner mask.

/// Native thread state and, for a waiting thread, the current parked badge state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedThreadParkState {
    ReadyOrRunning,
    Waiting { parked: bool },
    Inactive,
    /// Existing native behavior ignores a missing state. Treating it as a veto needs a
    /// separately reproduced regression and native proof.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedThreadParkedCensus {
    pub live: bool,
    pub all_parked: bool,
}

/// Preserve the native census rule: only runnable or waiting threads are relevant.
/// An overflowed snapshot is live but cannot establish that every relevant thread parked.
pub fn hosted_thread_parked_census(
    states: impl IntoIterator<Item = HostedThreadParkState>,
    overflow: bool,
) -> HostedThreadParkedCensus {
    let mut relevant = 0usize;
    let mut all_parked = true;
    for state in states {
        match state {
            HostedThreadParkState::ReadyOrRunning => {
                relevant += 1;
                all_parked = false;
            }
            HostedThreadParkState::Waiting { parked } => {
                relevant += 1;
                if !parked {
                    all_parked = false;
                }
            }
            HostedThreadParkState::Inactive | HostedThreadParkState::Unknown => {}
        }
    }
    HostedThreadParkedCensus {
        live: overflow || relevant != 0,
        all_parked: !overflow && relevant != 0 && all_parked,
    }
}

#[cfg(test)]
mod tests {
    use super::{hosted_thread_parked_census, HostedThreadParkState as State};

    #[test]
    fn terminal_worker_and_parked_waiter_establish_parked_owner() {
        let census = hosted_thread_parked_census(
            [State::Inactive, State::Waiting { parked: true }],
            false,
        );
        assert!(census.live);
        assert!(census.all_parked);
    }

    #[test]
    fn ready_running_or_unparked_waiting_alternate_blocks_parked_owner() {
        for alternate in [
            State::ReadyOrRunning,
            State::Waiting { parked: false },
        ] {
            let census = hosted_thread_parked_census(
                [State::Waiting { parked: true }, alternate],
                false,
            );
            assert!(census.live);
            assert!(!census.all_parked);
        }
    }

    #[test]
    fn unknown_alone_has_no_relevant_thread_but_does_not_veto_parked_waiter() {
        let unknown_only = hosted_thread_parked_census([State::Unknown], false);
        assert!(!unknown_only.live);
        assert!(!unknown_only.all_parked);

        let with_parked_waiter = hosted_thread_parked_census(
            [State::Unknown, State::Waiting { parked: true }],
            false,
        );
        assert!(with_parked_waiter.live);
        assert!(with_parked_waiter.all_parked);
    }

    #[test]
    fn overflow_blocks_parked_owner_even_with_parked_waiter() {
        let census = hosted_thread_parked_census([State::Waiting { parked: true }], true);
        assert!(census.live);
        assert!(!census.all_parked);

        let empty_overflow = hosted_thread_parked_census([], true);
        assert!(empty_overflow.live);
        assert!(!empty_overflow.all_parked);
    }
}
