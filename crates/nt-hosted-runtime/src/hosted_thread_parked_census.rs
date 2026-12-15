//! Pure per-owner hosted-thread census for the native wait-parked owner mask.

/// Native thread state and, for a waiting thread, the current parked badge state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostedThreadParkState {
    ReadyOrRunning,
    Waiting { parked: bool },
    Inactive,
    /// A live runtime thread without a PM state cannot prove that it parked.
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedThreadParkedCensus {
    pub live: bool,
    pub all_parked: bool,
}

/// A live runtime thread is relevant unless its state proves it inactive. Missing
/// state or an overflowed snapshot cannot establish that every live thread parked.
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
            HostedThreadParkState::Unknown => {
                relevant += 1;
                all_parked = false;
            }
            HostedThreadParkState::Inactive => {}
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
    fn unknown_only_live_thread_is_not_parked() {
        let unknown_only = hosted_thread_parked_census([State::Unknown], false);
        assert!(unknown_only.live);
        assert!(!unknown_only.all_parked);
    }

    #[test]
    fn unknown_thread_state_vetoes_parked_owner() {
        let census = hosted_thread_parked_census(
            [State::Waiting { parked: true }, State::Unknown],
            false,
        );
        assert!(census.live);
        assert!(!census.all_parked, "missing PM state cannot prove every thread parked");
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
