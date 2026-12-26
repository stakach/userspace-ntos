//! Identity and admission policy for retained component service Calls.

use core::sync::atomic::{AtomicU64, Ordering};

/// Every service kind sharing one physical ingress must draw from this issuer.
/// Exhaustion is terminal: wrapping would make an old semantic tombstone alias a new Call.
pub struct ServiceWaitTokenIssuer {
    next: AtomicU64,
}

impl ServiceWaitTokenIssuer {
    pub const fn new() -> Self {
        Self { next: AtomicU64::new(1) }
    }

    pub fn issue(&self) -> Option<u64> {
        self.next.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| current.checked_add(1))
            .ok()
            .filter(|token| *token != 0)
    }
}

impl Default for ServiceWaitTokenIssuer {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceWaitOccupancy {
    /// A physical Call or Reply can still be consumed by this owner.
    InFlight,
    /// The physical Reply was acknowledged; only exact semantic ownership remains.
    ReplyAcknowledged,
    Retired,
}

impl ServiceWaitOccupancy {
    pub const fn blocks_new_call(self) -> bool {
        matches!(self, Self::InFlight)
    }
}

/// Retire this route's finished forwards before the route accepts another one.
///
/// A forward stays in its table after its last Reply was sent, until some later pass sees that
/// the caller read it. The caller can run on first and submit again, on the same route and with
/// a packet at the same address, so its old row must be settled here rather than refuse it.
///
/// `last_reply_entered` answers `None` for a row this route does not own in its final phase, and
/// otherwise whether that final Reply was sent. `settle` retires such a row and says if it did.
/// Returns `false`, keeping the row, while one of the route's rows cannot retire yet.
pub fn retire_finished_rows<Row>(
    rows: &mut [Option<Row>],
    last_reply_entered: impl Fn(&Row) -> Option<bool>,
    mut settle: impl FnMut(&mut Row) -> bool,
) -> bool {
    for slot in rows {
        let Some(row) = slot.as_mut() else { continue };
        match last_reply_entered(row) {
            None => {}
            Some(true) if settle(row) => *slot = None,
            Some(_) => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Route, whether its last Reply was sent, and whether the caller read that Reply.
    struct Row(u32, Option<bool>, bool);

    fn retire(rows: &mut [Option<Row>], route: u32) -> bool {
        retire_finished_rows(rows, |row| row.1.filter(|_| row.0 == route), |row| row.2)
    }

    #[test]
    fn a_finished_row_leaves_before_its_route_submits_again() {
        let mut rows = [None, Some(Row(7, Some(true), true)), Some(Row(7, None, false))];
        assert!(retire(&mut rows, 7));
        assert!(rows[1].is_none());
        assert!(rows[2].is_some(), "a row still in progress is not finished");
    }

    #[test]
    fn a_row_that_cannot_retire_yet_is_kept_and_reported() {
        for row in [Row(7, Some(true), false), Row(7, Some(false), true)] {
            let mut rows = [Some(row)];
            assert!(!retire(&mut rows, 7));
            assert!(rows[0].is_some());
        }
    }

    #[test]
    fn another_routes_rows_are_left_alone() {
        let mut rows = [Some(Row(8, Some(true), true)), Some(Row(8, Some(false), false))];
        assert!(retire(&mut rows, 7));
        assert!(rows.iter().all(Option::is_some));
    }

    #[test]
    fn mixed_service_kinds_draw_disjoint_tokens() {
        let issuer = ServiceWaitTokenIssuer::new();
        let file = issuer.issue().unwrap();
        let source_pnp = issuer.issue().unwrap();
        let source_fsd = issuer.issue().unwrap();
        assert_eq!([file, source_pnp, source_fsd], [1, 2, 3]);
    }

    #[test]
    fn exhausted_sequence_never_wraps_to_an_old_token() {
        let issuer = ServiceWaitTokenIssuer { next: AtomicU64::new(u64::MAX) };
        assert_eq!(issuer.issue(), None);
        assert_eq!(issuer.issue(), None);
    }

    #[test]
    fn acknowledged_reply_does_not_occupy_reused_physical_dispatch() {
        assert!(ServiceWaitOccupancy::InFlight.blocks_new_call());
        assert!(!ServiceWaitOccupancy::ReplyAcknowledged.blocks_new_call());
        assert!(!ServiceWaitOccupancy::Retired.blocks_new_call());
    }
}
