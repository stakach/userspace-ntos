//! Value-only correlation of an installer Close gap with root-side observations.
//! The native executive owns counters and SC reads; this ledger only checks identity,
//! lifetime and monotonicity before a diagnostic can attribute their deltas.

use crate::{RuntimeSample, SpanOwner};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Row {
    owner: SpanOwner,
    return_at_100ns: u64,
    root: Option<RuntimeSample>,
    sampled: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RootRuntimeDelta {
    Classified { bound_us: u64, donated_us: u64 },
    Unavailable,
    ChangedContext,
    CounterRegression,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RootGapObservation {
    pub slot: usize,
    pub owner: SpanOwner,
    pub return_at_100ns: u64,
    pub observed_at_100ns: u64,
    pub root: RootRuntimeDelta,
}

/// Fixed slots parallel the native installer's bounded exact-owner rows. A slot is never
/// authority to read a Reply or to wake a thread; the full owner and return timestamp match.
pub struct RootServiceGapLedger<const N: usize> {
    rows: [Option<Row>; N],
}

/// Bounds even the cheap root-wide baseline reads when short gaps never consume
/// the separate long-gap sample budget.
pub struct RootGapBaselineBudget {
    limit: u64,
    used: u64,
    refused: u64,
}

impl RootGapBaselineBudget {
    pub const fn new(limit: u64) -> Self {
        Self { limit, used: 0, refused: 0 }
    }

    pub fn admit(&mut self) -> bool {
        if self.used == self.limit {
            self.refused = self.refused.saturating_add(1);
            false
        } else {
            self.used += 1;
            true
        }
    }

    pub fn used(&self) -> u64 { self.used }
    pub fn refused(&self) -> u64 { self.refused }
}

impl<const N: usize> RootServiceGapLedger<N> {
    pub const fn new() -> Self { Self { rows: [None; N] } }

    pub fn arm(&mut self, owner: SpanOwner, return_at_100ns: u64,
        root: Option<RuntimeSample>) -> Option<usize> {
        let slot = self.rows.iter().position(|row| row.is_some_and(|row| row.owner == owner))
            .or_else(|| self.rows.iter().position(Option::is_none))?;
        self.rows[slot] = Some(Row { owner, return_at_100ns, root, sampled: false });
        Some(slot)
    }

    pub fn sample(&mut self, owner: SpanOwner, return_at_100ns: u64,
        observed_at_100ns: u64, root: Option<RuntimeSample>) -> Option<RootGapObservation> {
        let (slot, row) = self.exact(owner, return_at_100ns)?;
        if observed_at_100ns < return_at_100ns { return None; }
        self.rows[slot].as_mut()?.sampled = true;
        Some(observation(slot, row, observed_at_100ns, root))
    }

    /// The counter baseline is taken before the native SC read. Attach that independent
    /// read only if the same exact Close is still present after the debug IPC.
    pub fn attach_root_runtime(&mut self, owner: SpanOwner, return_at_100ns: u64,
        root: Option<RuntimeSample>) -> bool {
        let Some((slot, _)) = self.exact(owner, return_at_100ns) else { return false; };
        self.rows[slot].as_mut().unwrap().root = root;
        true
    }

    /// The next same-owner table entry consumes this gap. Only an actual Unmap following a
    /// sampled Close emits a completed interval; other entries discard the old baseline.
    pub fn finish(&mut self, owner: SpanOwner, return_at_100ns: u64,
        observed_at_100ns: u64, is_unmap: bool,
        root: Option<RuntimeSample>) -> Option<RootGapObservation> {
        let (slot, row) = self.exact(owner, return_at_100ns)?;
        self.rows[slot] = None;
        (is_unmap && row.sampled && observed_at_100ns >= return_at_100ns)
            .then(|| observation(slot, row, observed_at_100ns, root))
    }

    pub fn retire(&mut self, owner: SpanOwner) {
        if let Some(slot) = self.rows.iter().position(|row| row.is_some_and(|row| row.owner == owner)) {
            self.rows[slot] = None;
        }
    }

    /// Only a matching exact Close may index the native counter baseline.
    pub fn slot(&self, owner: SpanOwner, return_at_100ns: u64) -> Option<usize> {
        self.exact(owner, return_at_100ns).map(|(slot, _)| slot)
    }

    fn exact(&self, owner: SpanOwner, return_at_100ns: u64) -> Option<(usize, Row)> {
        self.rows.iter().enumerate().find_map(|(slot, row)| row
            .filter(|row| row.owner == owner && row.return_at_100ns == return_at_100ns)
            .map(|row| (slot, row)))
    }
}

impl<const N: usize> Default for RootServiceGapLedger<N> {
    fn default() -> Self { Self::new() }
}

/// Classify two cumulative reads without treating a missing or changed SC as
/// elapsed CPU time. Bound and donated time remain separate counters.
pub fn classify_runtime_delta(start: Option<RuntimeSample>, end: Option<RuntimeSample>)
    -> RootRuntimeDelta {
    match (start, end) {
        (Some(start), Some(end)) if start.sched_context != end.sched_context =>
            RootRuntimeDelta::ChangedContext,
        (Some(start), Some(end)) if end.bound_us < start.bound_us
            || end.donated_us < start.donated_us => RootRuntimeDelta::CounterRegression,
        (Some(start), Some(end)) if start.sched_context != 0 =>
            RootRuntimeDelta::Classified { bound_us: end.bound_us - start.bound_us,
                donated_us: end.donated_us - start.donated_us },
        _ => RootRuntimeDelta::Unavailable,
    }
}

fn observation(slot: usize, row: Row, observed_at_100ns: u64,
    end: Option<RuntimeSample>) -> RootGapObservation {
    let root = classify_runtime_delta(row.root, end);
    RootGapObservation { slot, owner: row.owner, return_at_100ns: row.return_at_100ns,
        observed_at_100ns, root }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CounterDelta {
    pub index: usize,
    pub ticks: u64,
}

/// Completed-call inclusive TSC counters from the root's unified ingress. A receive can
/// block, so its elapsed ticks are not proof of CPU execution without root SC evidence.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IngressPhaseCost {
    pub calls: u64,
    pub ticks: u64,
    pub clock_regressions: u64,
}

impl IngressPhaseCost {
    pub const EMPTY: Self = Self { calls: 0, ticks: 0, clock_regressions: 0 };

    fn checked_delta(self, before: Self) -> Option<Self> {
        Some(Self {
            calls: self.calls.checked_sub(before.calls)?,
            ticks: self.ticks.checked_sub(before.ticks)?,
            clock_regressions: self.clock_regressions.checked_sub(before.clock_regressions)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IngressPhaseCosts {
    pub take_hosted: IngressPhaseCost,
    pub autonomous: IngressPhaseCost,
    pub receive: IngressPhaseCost,
}

impl IngressPhaseCosts {
    pub const EMPTY: Self = Self { take_hosted: IngressPhaseCost::EMPTY,
        autonomous: IngressPhaseCost::EMPTY, receive: IngressPhaseCost::EMPTY };

    pub fn checked_delta(self, before: Self) -> Option<Self> {
        Some(Self {
            take_hosted: self.take_hosted.checked_delta(before.take_hosted)?,
            autonomous: self.autonomous.checked_delta(before.autonomous)?,
            receive: self.receive.checked_delta(before.receive)?,
        })
    }
}

/// Rank cumulative counter changes without accepting a wrap/regression as huge work.
/// All counters must be monotonic, including those outside the returned top set.
pub fn top_counter_deltas<const TOP: usize>(before: &[u64], mut current: impl FnMut(usize) -> u64)
    -> Option<[Option<CounterDelta>; TOP]> {
    let mut top = [None; TOP];
    for (index, &start) in before.iter().enumerate() {
        let end = current(index);
        let ticks = end.checked_sub(start)?;
        if ticks == 0 { continue; }
        let entry = CounterDelta { index, ticks };
        for rank in 0..TOP {
            if top[rank].is_none_or(|old: CounterDelta| ticks > old.ticks) {
                for lower in (rank + 1..TOP).rev() { top[lower] = top[lower - 1]; }
                top[rank] = Some(entry);
                break;
            }
        }
    }
    Some(top)
}

/// Cumulative, inclusive work in one registered Read/Write table dispatch family.
/// Requested bytes describe the call argument, not a completed transfer.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HotIoCost {
    pub calls: u64,
    pub ticks: u64,
    pub serial_bytes: u64,
    pub requested_bytes: u64,
    pub known_request_calls: u64,
}

impl HotIoCost {
    pub const EMPTY: Self = Self { calls: 0, ticks: 0, serial_bytes: 0,
        requested_bytes: 0, known_request_calls: 0 };

    fn checked_delta(self, before: Self) -> Option<Self> {
        Some(Self {
            calls: self.calls.checked_sub(before.calls)?,
            ticks: self.ticks.checked_sub(before.ticks)?,
            serial_bytes: self.serial_bytes.checked_sub(before.serial_bytes)?,
            requested_bytes: self.requested_bytes.checked_sub(before.requested_bytes)?,
            known_request_calls: self.known_request_calls.checked_sub(before.known_request_calls)?,
        })
    }
}

/// A process slot is authoritative only with its hosted generation. An empty slot has
/// generation zero and all-zero counters.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HotProcessCost {
    pub generation: u64,
    pub read: HotIoCost,
    pub write: HotIoCost,
}

impl HotProcessCost {
    pub const EMPTY: Self = Self { generation: 0, read: HotIoCost::EMPTY,
        write: HotIoCost::EMPTY };
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HotProcessDelta {
    pub process_index: usize,
    pub generation: u64,
    pub read: HotIoCost,
    pub write: HotIoCost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HotProcessRank<const TOP: usize> {
    pub top: [Option<HotProcessDelta>; TOP],
    pub omitted_owners: u64,
    pub changed_owners: u64,
}

/// Rank exact-generation work within one baseline window. Reused slots are excluded;
/// a counter regression refuses the whole window rather than claiming missing work is zero.
pub fn rank_hot_process_deltas<const N: usize, const TOP: usize>(
    before: &[HotProcessCost; N], after: &[HotProcessCost; N],
) -> Option<HotProcessRank<TOP>> {
    let mut top = [None; TOP];
    let mut seen = 0u64;
    let mut changed = 0u64;
    for (process_index, (&old, &new)) in before.iter().zip(after).enumerate() {
        if new.generation == 0 {
            if new != HotProcessCost::EMPTY { return None; }
            changed += u64::from(old.generation != 0);
            continue;
        }
        let baseline = if old.generation == new.generation {
            old
        } else if old == HotProcessCost::EMPTY {
            HotProcessCost { generation: new.generation, ..HotProcessCost::EMPTY }
        } else {
            changed += 1;
            continue;
        };
        let read = new.read.checked_delta(baseline.read)?;
        let write = new.write.checked_delta(baseline.write)?;
        let ticks = read.ticks.checked_add(write.ticks)?;
        if read.calls == 0 && write.calls == 0 { continue; }
        seen += 1;
        let entry = HotProcessDelta { process_index, generation: new.generation, read, write };
        for rank in 0..TOP {
            let prior_ticks = top[rank].map(|prior: HotProcessDelta|
                prior.read.ticks.saturating_add(prior.write.ticks));
            if prior_ticks.is_none_or(|prior| ticks > prior) {
                for lower in (rank + 1..TOP).rev() { top[lower] = top[lower - 1]; }
                top[rank] = Some(entry);
                break;
            }
        }
    }
    let displayed = top.iter().filter(|entry| entry.is_some()).count() as u64;
    Some(HotProcessRank { top, omitted_owners: seen - displayed, changed_owners: changed })
}

/// A nested dispatch can retire and reuse the PI before the outer call returns.
/// Refuse its stale cost instead of reintroducing the old generation in a census row.
pub fn exact_dispatch_generation(start: Option<u64>, end: Option<u64>) -> Option<u64> {
    start.filter(|generation| *generation != 0 && end == Some(*generation))
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: SpanOwner = SpanOwner { process_index: 14, process_generation: 19,
        thread_id: 540, thread_generation: 1 };
    const NEXT: SpanOwner = SpanOwner { process_generation: 20, ..A };
    const ROOT: RuntimeSample = RuntimeSample { sched_context: 14,
        bound_us: 100, donated_us: 2 };

    #[test]
    fn unified_ingress_delta_refuses_any_regressed_counter() {
        let before = IngressPhaseCosts {
            take_hosted: IngressPhaseCost { calls: 3, ticks: 300, clock_regressions: 0 },
            autonomous: IngressPhaseCost { calls: 5, ticks: 500, clock_regressions: 1 },
            receive: IngressPhaseCost { calls: 7, ticks: 700, clock_regressions: 0 },
        };
        let after = IngressPhaseCosts {
            take_hosted: IngressPhaseCost { calls: 6, ticks: 390, clock_regressions: 0 },
            autonomous: IngressPhaseCost { calls: 7, ticks: 560, clock_regressions: 2 },
            receive: IngressPhaseCost { calls: 8, ticks: 710, clock_regressions: 0 },
        };
        assert_eq!(after.checked_delta(before), Some(IngressPhaseCosts {
            take_hosted: IngressPhaseCost { calls: 3, ticks: 90, clock_regressions: 0 },
            autonomous: IngressPhaseCost { calls: 2, ticks: 60, clock_regressions: 1 },
            receive: IngressPhaseCost { calls: 1, ticks: 10, clock_regressions: 0 },
        }));
        assert!(IngressPhaseCosts { receive: IngressPhaseCost { ticks: 699,
            ..after.receive }, ..after }.checked_delta(before).is_none());
        assert!(IngressPhaseCosts { autonomous: IngressPhaseCost { calls: 4,
            ..after.autonomous }, ..after }.checked_delta(before).is_none());
        assert!(IngressPhaseCosts { take_hosted: IngressPhaseCost { clock_regressions: 0,
            ..after.take_hosted }, ..after }.checked_delta(
                IngressPhaseCosts { take_hosted: IngressPhaseCost { clock_regressions: 1,
                    ..before.take_hosted }, ..before }).is_none());
    }

    #[test]
    fn exact_owner_generation_and_return_are_required() {
        let mut ledger = RootServiceGapLedger::<2>::new();
        assert_eq!(ledger.arm(A, 100, Some(ROOT)), Some(0));
        assert_eq!(ledger.sample(NEXT, 100, 600, Some(ROOT)), None);
        assert_eq!(ledger.sample(A, 101, 600, Some(ROOT)), None);
        assert_eq!(ledger.finish(A, 100, 610, true, Some(ROOT)), None);
        assert_eq!(ledger.arm(A, 700, Some(ROOT)), Some(0));
        let sample = ledger.sample(A, 700, 5_700,
            Some(RuntimeSample { bound_us: 4_100, ..ROOT })).unwrap();
        assert_eq!(sample.root, RootRuntimeDelta::Classified {
            bound_us: 4_000, donated_us: 0 });
        assert_eq!(ledger.finish(A, 700, 6_000, true,
            Some(RuntimeSample { bound_us: 4_200, ..ROOT })).unwrap().root,
            RootRuntimeDelta::Classified { bound_us: 4_100, donated_us: 0 });
        assert_eq!(ledger.sample(A, 700, 6_100, Some(ROOT)), None);
    }

    #[test]
    fn unrelated_entry_and_stale_cap_never_inherit_a_gap() {
        let mut ledger = RootServiceGapLedger::<1>::new();
        assert_eq!(ledger.arm(A, 100, Some(ROOT)), Some(0));
        assert!(ledger.sample(A, 100, 600, Some(ROOT)).is_some());
        assert_eq!(ledger.finish(A, 100, 700, false, Some(ROOT)), None);
        assert_eq!(ledger.arm(NEXT, 800, Some(ROOT)), Some(0));
        assert_eq!(ledger.sample(A, 100, 900, Some(ROOT)), None);
        let changed = RuntimeSample { sched_context: 99, ..ROOT };
        assert_eq!(ledger.sample(NEXT, 800, 900, Some(changed)).unwrap().root,
            RootRuntimeDelta::ChangedContext);
        ledger.retire(NEXT);
        assert_eq!(ledger.finish(NEXT, 800, 1_000, true, Some(ROOT)), None);
    }

    #[test]
    fn top_deltas_reject_regression_and_keep_largest() {
        let after = [11, 5, 3, 9];
        assert_eq!(top_counter_deltas::<2>(&[1, 2, 3, 4], |index| after[index]),
            Some([Some(CounterDelta { index: 0, ticks: 10 }),
                Some(CounterDelta { index: 3, ticks: 5 })]));
        let regressed = [4, 1];
        assert_eq!(top_counter_deltas::<2>(&[1, 2], |index| regressed[index]), None);
    }

    #[test]
    fn short_gaps_cannot_spend_unbounded_baselines() {
        let mut budget = RootGapBaselineBudget::new(2);
        assert!(budget.admit());
        assert!(budget.admit());
        assert!(!budget.admit());
        assert_eq!((budget.used(), budget.refused()), (2, 1));
    }

    #[test]
    fn hot_process_ranking_requires_the_exact_generation() {
        let before = [
            HotProcessCost { generation: 19, read: HotIoCost {
                calls: 4, ticks: 40, serial_bytes: 2, requested_bytes: 100,
                known_request_calls: 4 }, ..HotProcessCost::EMPTY },
            HotProcessCost { generation: 20, ..HotProcessCost::EMPTY },
            HotProcessCost::EMPTY,
            HotProcessCost::EMPTY,
        ];
        let after = [
            HotProcessCost { generation: 19, read: HotIoCost {
                calls: 6, ticks: 90, serial_bytes: 5, requested_bytes: 180,
                known_request_calls: 6 }, ..HotProcessCost::EMPTY },
            HotProcessCost { generation: 21, read: HotIoCost {
                calls: 99, ticks: 999, ..HotIoCost::EMPTY }, ..HotProcessCost::EMPTY },
            HotProcessCost { generation: 22, write: HotIoCost {
                calls: 3, ticks: 30, serial_bytes: 1, requested_bytes: 60,
                known_request_calls: 3 }, ..HotProcessCost::EMPTY },
            HotProcessCost::EMPTY,
        ];
        let ranked = rank_hot_process_deltas::<4, 1>(&before, &after).unwrap();
        assert_eq!(ranked.changed_owners, 1);
        assert_eq!(ranked.omitted_owners, 1);
        assert_eq!(ranked.top[0], Some(HotProcessDelta {
            process_index: 0, generation: 19,
            read: HotIoCost { calls: 2, ticks: 50, serial_bytes: 3,
                requested_bytes: 80, known_request_calls: 2 },
            write: HotIoCost::EMPTY,
        }));
    }

    #[test]
    fn hot_process_ranking_rejects_regression_even_outside_top() {
        let before = [HotProcessCost { generation: 7, read: HotIoCost {
            calls: 3, ticks: 30, serial_bytes: 4, requested_bytes: 90,
            known_request_calls: 3 }, ..HotProcessCost::EMPTY }];
        let after = [HotProcessCost { generation: 7, read: HotIoCost {
            calls: 4, ticks: 31, serial_bytes: 3, requested_bytes: 100,
            known_request_calls: 4 }, ..HotProcessCost::EMPTY }];
        assert_eq!(rank_hot_process_deltas::<1, 1>(&before, &after), None);
    }

    #[test]
    fn nested_slot_reuse_cannot_resurrect_a_stale_dispatch_generation() {
        assert_eq!(exact_dispatch_generation(Some(20), Some(20)), Some(20));
        assert_eq!(exact_dispatch_generation(Some(20), Some(21)), None);
        assert_eq!(exact_dispatch_generation(Some(20), None), None);
        assert_eq!(exact_dispatch_generation(None, Some(21)), None);
        assert_eq!(exact_dispatch_generation(Some(0), Some(0)), None);
    }
}
