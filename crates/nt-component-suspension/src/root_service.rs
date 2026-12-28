//! What root's own service pass decides beside a parked turn: which due wait it answers, and
//! whether it did the scheduler service a parked member is owed.

/// Whether one completed root scheduler service lets a member that yielded for it run again.
/// The first empty service is enough: the member asked for a service, not for work. A member
/// that yielded again waits until root really had work to do, so it cannot spin.
pub const fn root_service_epoch_advances(
    service_completed: bool,
    root_worked: bool,
    first_owed_yield: bool,
) -> bool {
    service_completed && (root_worked || first_owed_yield)
}

/// The sequence of the due wait with the earliest deadline; the older wait goes first on a
/// tie. Each row is `(sequence, due, deadline key)`.
pub fn oldest_due_wait(rows: impl IntoIterator<Item = (u64, bool, i128)>) -> Option<u64> {
    rows.into_iter()
        .filter_map(|(sequence, due, deadline_key)| due.then_some((deadline_key, sequence)))
        .min()
        .map(|(_, sequence)| sequence)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_empty_completed_service_releases_one_yield_but_not_a_repeat() {
        assert!(root_service_epoch_advances(true, false, true));
        assert!(!root_service_epoch_advances(true, false, false));
        assert!(root_service_epoch_advances(true, true, false));
        for (worked, first) in [(false, true), (true, false)] {
            assert!(
                !root_service_epoch_advances(false, worked, first),
                "a refused service cannot satisfy a member's owed service"
            );
        }
    }

    #[test]
    fn the_due_wait_with_the_earliest_deadline_is_answered_first() {
        assert_eq!(
            oldest_due_wait([(1, true, 9), (4, false, 0), (6, true, 5), (5, true, 5)]),
            Some(5)
        );
        assert_eq!(oldest_due_wait([(2, false, 0)]), None);
    }
}
