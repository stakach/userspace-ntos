//! Fixed root-pump budget for retained IRQ forward reconciliation.

pub const HOSTED_IRQ_PENDING_SCAN_BUDGET: usize = 32;

/// Scheduling state only: the retained dispatch row remains the sole authority.
pub struct HostedIrqPendingScanCursor {
    next: usize,
}

impl HostedIrqPendingScanCursor {
    pub const fn new() -> Self { Self { next: 0 } }

    /// Return at most one bounded pass through the row table. The caller still
    /// authenticates each current row and skips every non-Pending owner.
    pub fn next_window(&mut self, rows: usize) -> impl Iterator<Item = usize> + 'static {
        let count = rows.min(HOSTED_IRQ_PENDING_SCAN_BUDGET);
        let start = if rows == 0 { 0 } else { self.next % rows };
        self.next = if rows == 0 || count >= rows - start {
            count.saturating_sub(rows - start)
        } else {
            start + count
        };
        (0..count).map(move |offset| {
            if offset >= rows - start { offset - (rows - start) }
            else { start + offset }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    #[test]
    fn pending_scan_rotates_fixed_budget_without_skip_or_replay() {
        let rows = HOSTED_IRQ_PENDING_SCAN_BUDGET * 2 + 11;
        let mut cursor = HostedIrqPendingScanCursor::new();
        let mut visits = vec![0usize; rows];
        let mut first_cycle = Vec::new();
        for pass in 0..3 {
            let window: Vec<_> = cursor.next_window(rows).collect();
            assert_eq!(window.len(), HOSTED_IRQ_PENDING_SCAN_BUDGET,
                "one pump may inspect at most its fixed row budget");
            let mut unique = window.clone();
            unique.sort_unstable();
            unique.dedup();
            assert_eq!(unique.len(), window.len(), "a pass must not replay one row");
            for slot in window {
                assert!(slot < rows);
                visits[slot] += 1;
                if pass < 2 || first_cycle.len() < rows {
                    first_cycle.push(slot);
                }
            }
        }
        assert!(visits.iter().all(|count| *count > 0),
            "a retained Pending owner beyond the first budget must eventually be inspected");
        let mut first_unique = first_cycle[..rows].to_vec();
        first_unique.sort_unstable();
        first_unique.dedup();
        assert_eq!(first_unique.len(), rows,
            "the first full rotation cannot skip or replay a retained row");

        let short: Vec<_> = cursor.next_window(5).collect();
        assert_eq!(short.len(), 5, "a shortened table is inspected once per pass");
        let mut short_unique = short;
        short_unique.sort_unstable();
        short_unique.dedup();
        assert_eq!(short_unique.len(), 5);
        assert_eq!(cursor.next_window(0).count(), 0);
    }
}
