//! Exact File/IRP timing inside one installer Close-to-Unmap gap.
//!
//! Value-only diagnostics. A ticket is an observation join, never dispatch authority.

use crate::{
    HostedFileRpcDiagnostic, HostedFileRpcDurations, HostedFileRpcIdentity, HostedFileRpcMarks,
    SpanOwner,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GapFileRpcDispatch {
    Direct,
    QueuedRedrive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GapFileRpcRefusal {
    Yielded,
    NoEntry,
    /// The guard ended without an acknowledged terminal; no boundary crossing is implied.
    Incomplete,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcIdentity {
    pub process_index: usize,
    pub process_generation: u64,
    pub file_id: u64,
    pub device_id: u64,
    pub irp_id: u64,
    pub major: u8,
    pub dispatch: GapFileRpcDispatch,
}

/// Grouping excludes the canonical IRP number; each operation still requires its exact ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcRoute {
    pub process_index: usize,
    pub process_generation: u64,
    pub file_id: u64,
    pub device_id: u64,
    pub major: u8,
    pub dispatch: GapFileRpcDispatch,
}

impl GapFileRpcIdentity {
    pub const fn route(self) -> GapFileRpcRoute {
        GapFileRpcRoute {
            process_index: self.process_index,
            process_generation: self.process_generation,
            file_id: self.file_id,
            device_id: self.device_id,
            major: self.major,
            dispatch: self.dispatch,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcGroup {
    pub route: GapFileRpcRoute,
    pub calls: u64,
    pub phases: HostedFileRpcDurations,
    /// Inclusive elapsed time of each completed IRP on this route, in 100 ns units.
    pub wall_total_100ns: u64,
}

const ZERO_PHASES: HostedFileRpcDurations = HostedFileRpcDurations {
    prepare: 0,
    pump: 0,
    invoke_other: 0,
    terminal: 0,
    bank: 0,
    total: 0,
};

fn add_phases(total: &mut HostedFileRpcDurations, phases: HostedFileRpcDurations) {
    total.prepare = total.prepare.saturating_add(phases.prepare);
    total.pump = total.pump.saturating_add(phases.pump);
    total.invoke_other = total.invoke_other.saturating_add(phases.invoke_other);
    total.terminal = total.terminal.saturating_add(phases.terminal);
    total.bank = total.bank.saturating_add(phases.bank);
    total.total = total.total.saturating_add(phases.total);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcEntry {
    pub identity: GapFileRpcIdentity,
    pub phases: HostedFileRpcDurations,
    pub wall_marks: GapFileRpcWallMarks,
    pub wall_total_100ns: u64,
}

/// One clock for the inclusive File RPC interval; equal adjacent marks are valid at 100 ns
/// resolution. These marks are independent of the TSC phase partition.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcWallMarks {
    pub entered: u64,
    pub invoked: u64,
    pub returned: u64,
    pub terminal: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct GapFileRpcSnapshot<const OPS: usize> {
    /// First bounded exact-IRP examples; later completions remain in the group totals.
    pub entries: [Option<GapFileRpcEntry>; OPS],
    pub groups: [Option<GapFileRpcGroup>; OPS],
    pub total_phases: HostedFileRpcDurations,
    pub route_overflow_phases: HostedFileRpcDurations,
    /// Sum of completed IRP elapsed times; concurrent calls can overlap.
    pub total_wall_100ns: u64,
    pub route_overflow_wall_100ns: u64,
    pub attempted: u64,
    pub completed: u64,
    pub active: u64,
    pub straddled: u64,
    pub mismatched: u64,
    pub unknown_identity: u64,
    pub changed_generation: u64,
    pub unknown_clock: u64,
    pub rejected_marks: u64,
    pub capacity_overflow: u64,
    pub sample_overflow: u64,
    pub route_overflow: u64,
    pub yielded: u64,
    pub no_entry: u64,
    pub incomplete: u64,
}

impl<const OPS: usize> GapFileRpcSnapshot<OPS> {
    const fn empty() -> Self {
        Self {
            entries: [None; OPS],
            groups: [None; OPS],
            total_phases: ZERO_PHASES,
            route_overflow_phases: ZERO_PHASES,
            total_wall_100ns: 0,
            route_overflow_wall_100ns: 0,
            attempted: 0,
            completed: 0,
            active: 0,
            straddled: 0,
            mismatched: 0,
            unknown_identity: 0,
            changed_generation: 0,
            unknown_clock: 0,
            rejected_marks: 0,
            capacity_overflow: 0,
            sample_overflow: 0,
            route_overflow: 0,
            yielded: 0,
            no_entry: 0,
            incomplete: 0,
        }
    }

    /// Every admitted observation is either still active or in exactly one final bucket.
    /// Wrong-identity attempts are independent refusals and do not consume an observation.
    pub fn reconciles(&self) -> bool {
        let buckets = [
            self.completed,
            self.active,
            self.straddled,
            self.unknown_identity,
            self.changed_generation,
            self.unknown_clock,
            self.rejected_marks,
            self.capacity_overflow,
            self.yielded,
            self.no_entry,
            self.incomplete,
        ];
        let accounted = buckets.into_iter().try_fold(0u64, u64::checked_add);
        let grouped = self
            .groups
            .iter()
            .flatten()
            .try_fold(0u64, |count, group| count.checked_add(group.calls));
        let sampled = self.entries.iter().flatten().count() as u64;
        let grouped_wall = self.groups.iter().flatten().try_fold(0u64,
            |wall, group| wall.checked_add(group.wall_total_100ns));
        accounted == Some(self.attempted)
            && grouped.and_then(|count| count.checked_add(self.route_overflow))
                == Some(self.completed)
            && sampled.checked_add(self.sample_overflow) == Some(self.completed)
            && grouped_wall.and_then(|wall| wall.checked_add(self.route_overflow_wall_100ns))
                == Some(self.total_wall_100ns)
    }
}

#[derive(Clone, Copy)]
pub struct GapFileRpcTicket {
    row: usize,
    owner: SpanOwner,
    return_at_100ns: u64,
    operation: usize,
    serial: u64,
}

pub type GapFileRpcTickets<const ROWS: usize> = [Option<GapFileRpcTicket>; ROWS];

#[derive(Clone, Copy)]
struct Active {
    identity: GapFileRpcIdentity,
    entered_at_100ns: u64,
    serial: u64,
}

struct Row<const OPS: usize> {
    owner: SpanOwner,
    return_at_100ns: u64,
    next_serial: u64,
    active: [Option<Active>; OPS],
    snapshot: GapFileRpcSnapshot<OPS>,
}

pub struct RootGapFileRpcLedger<const ROWS: usize, const OPS: usize> {
    rows: [Option<Row<OPS>>; ROWS],
}

impl<const ROWS: usize, const OPS: usize> RootGapFileRpcLedger<ROWS, OPS> {
    pub const fn new() -> Self {
        Self {
            rows: [const { None }; ROWS],
        }
    }

    pub fn arm(&mut self, slot: usize, owner: SpanOwner, return_at_100ns: u64) -> bool {
        let Some(row) = self.rows.get_mut(slot) else {
            return false;
        };
        // The root gap and route ledgers replace an older Close for this owner in place.
        if row.as_ref().is_some_and(|existing| existing.owner != owner)
            || owner.process_generation == 0
            || owner.thread_generation == 0
            || return_at_100ns == 0
        {
            return false;
        }
        *row = Some(Row {
            owner,
            return_at_100ns,
            next_serial: 1,
            active: [None; OPS],
            snapshot: GapFileRpcSnapshot::empty(),
        });
        true
    }

    /// Record an authenticated File origin under its own identity in each open gap.
    /// The gap owner can be waiting while the root services another process's request.
    /// A marker still active at retirement is reported as straddled.
    pub fn begin(
        &mut self,
        identity: GapFileRpcIdentity,
        current_generation: Option<u64>,
        entered_at_100ns: u64,
    ) -> GapFileRpcTickets<ROWS> {
        let mut tickets = [None; ROWS];
        for (slot, row) in self.rows.iter_mut().enumerate() {
            let Some(row) = row.as_mut() else {
                continue;
            };
            row.snapshot.attempted = row.snapshot.attempted.saturating_add(1);
            if !matches!(identity.major, 3 | 4)
                || identity.process_index == 0
                || identity.process_generation == 0
                || identity.file_id == 0
                || identity.device_id == 0
                || identity.irp_id == 0
            {
                row.snapshot.unknown_identity = row.snapshot.unknown_identity.saturating_add(1);
                continue;
            }
            let Some(current_generation) = current_generation.filter(|generation| *generation != 0)
            else {
                row.snapshot.unknown_identity = row.snapshot.unknown_identity.saturating_add(1);
                continue;
            };
            if current_generation != identity.process_generation
                || row.owner.process_index == identity.process_index
                    && row.owner.process_generation != identity.process_generation
            {
                row.snapshot.changed_generation = row.snapshot.changed_generation.saturating_add(1);
                continue;
            }
            if entered_at_100ns == 0 {
                row.snapshot.unknown_clock = row.snapshot.unknown_clock.saturating_add(1);
                continue;
            }
            if entered_at_100ns < row.return_at_100ns {
                row.snapshot.straddled = row.snapshot.straddled.saturating_add(1);
                continue;
            }
            let Some(operation) = row.active.iter().position(Option::is_none) else {
                row.snapshot.capacity_overflow = row.snapshot.capacity_overflow.saturating_add(1);
                continue;
            };
            let Some(next) = row.next_serial.checked_add(1) else {
                row.snapshot.capacity_overflow = row.snapshot.capacity_overflow.saturating_add(1);
                continue;
            };
            let serial = row.next_serial;
            row.next_serial = next;
            row.active[operation] = Some(Active {
                identity,
                entered_at_100ns,
                serial,
            });
            row.snapshot.active = row.snapshot.active.saturating_add(1);
            tickets[slot] = Some(GapFileRpcTicket {
                row: slot,
                owner: row.owner,
                return_at_100ns: row.return_at_100ns,
                operation,
                serial,
            });
        }
        tickets
    }

    pub fn finish(
        &mut self,
        tickets: GapFileRpcTickets<ROWS>,
        identity: GapFileRpcIdentity,
        marks: HostedFileRpcMarks,
        wall_marks: GapFileRpcWallMarks,
    ) {
        for ticket in tickets.into_iter().flatten() {
            let Some(row) = self.claimed_row(ticket, identity) else {
                continue;
            };
            let active = row.active[ticket.operation].take().unwrap();
            row.snapshot.active -= 1;
            if wall_marks.entered != active.entered_at_100ns
                || wall_marks.entered == 0 || wall_marks.invoked == 0
                || wall_marks.returned == 0 || wall_marks.terminal == 0
                || wall_marks.entered > wall_marks.invoked
                || wall_marks.invoked > wall_marks.returned
                || wall_marks.returned > wall_marks.terminal
            {
                row.snapshot.unknown_clock = row.snapshot.unknown_clock.saturating_add(1);
                continue;
            }
            if marks.entered == 0
                || marks.invoked == 0
                || marks.returned == 0
                || marks.terminal == 0
            {
                row.snapshot.rejected_marks = row.snapshot.rejected_marks.saturating_add(1);
                continue;
            }
            let rpc = HostedFileRpcIdentity {
                irp_id: identity.irp_id,
                major: identity.major,
            };
            let phases = HostedFileRpcDiagnostic::new().record(rpc, rpc, marks);
            let Some(phases) = phases else {
                row.snapshot.rejected_marks = row.snapshot.rejected_marks.saturating_add(1);
                continue;
            };
            row.snapshot.completed = row.snapshot.completed.saturating_add(1);
            add_phases(&mut row.snapshot.total_phases, phases);
            let wall = wall_marks.terminal - wall_marks.entered;
            row.snapshot.total_wall_100ns = row.snapshot.total_wall_100ns.saturating_add(wall);
            let route = identity.route();
            if let Some(group) = row
                .snapshot
                .groups
                .iter_mut()
                .flatten()
                .find(|group| group.route == route)
            {
                group.calls = group.calls.saturating_add(1);
                add_phases(&mut group.phases, phases);
                group.wall_total_100ns = group.wall_total_100ns.saturating_add(wall);
            } else if let Some(slot) = row.snapshot.groups.iter_mut().find(|slot| slot.is_none()) {
                *slot = Some(GapFileRpcGroup {
                    route,
                    calls: 1,
                    phases,
                    wall_total_100ns: wall,
                });
            } else {
                row.snapshot.route_overflow = row.snapshot.route_overflow.saturating_add(1);
                add_phases(&mut row.snapshot.route_overflow_phases, phases);
                row.snapshot.route_overflow_wall_100ns = row.snapshot.route_overflow_wall_100ns
                    .saturating_add(wall);
            }
            if let Some(entry) = row
                .snapshot
                .entries
                .iter_mut()
                .find(|entry| entry.is_none())
            {
                *entry = Some(GapFileRpcEntry { identity, phases, wall_marks,
                    wall_total_100ns: wall });
            } else {
                row.snapshot.sample_overflow = row.snapshot.sample_overflow.saturating_add(1);
            }
        }
    }

    pub fn refuse(
        &mut self,
        tickets: GapFileRpcTickets<ROWS>,
        identity: GapFileRpcIdentity,
        reason: GapFileRpcRefusal,
    ) {
        for ticket in tickets.into_iter().flatten() {
            let Some(row) = self.claimed_row(ticket, identity) else {
                continue;
            };
            row.active[ticket.operation] = None;
            row.snapshot.active -= 1;
            match reason {
                GapFileRpcRefusal::Yielded => {
                    row.snapshot.yielded = row.snapshot.yielded.saturating_add(1);
                }
                GapFileRpcRefusal::NoEntry => {
                    row.snapshot.no_entry = row.snapshot.no_entry.saturating_add(1);
                }
                GapFileRpcRefusal::Incomplete => {
                    row.snapshot.incomplete = row.snapshot.incomplete.saturating_add(1);
                }
            }
        }
    }

    fn claimed_row(
        &mut self,
        ticket: GapFileRpcTicket,
        identity: GapFileRpcIdentity,
    ) -> Option<&mut Row<OPS>> {
        let row = self.rows.get_mut(ticket.row)?.as_mut()?;
        if row.owner != ticket.owner || row.return_at_100ns != ticket.return_at_100ns {
            return None;
        }
        let active = row.active.get(ticket.operation)?.as_ref()?;
        if active.serial != ticket.serial {
            return None;
        }
        if active.identity != identity {
            row.snapshot.mismatched = row.snapshot.mismatched.saturating_add(1);
            return None;
        }
        Some(row)
    }

    pub fn sample(
        &self,
        slot: usize,
        owner: SpanOwner,
        return_at_100ns: u64,
    ) -> Option<GapFileRpcSnapshot<OPS>> {
        self.rows
            .get(slot)?
            .as_ref()
            .filter(|row| row.owner == owner && row.return_at_100ns == return_at_100ns)
            .map(|row| row.snapshot)
    }

    pub fn retire(
        &mut self,
        slot: usize,
        owner: SpanOwner,
        return_at_100ns: u64,
    ) -> Option<GapFileRpcSnapshot<OPS>> {
        self.sample(slot, owner, return_at_100ns)?;
        let mut row = self.rows[slot].take().unwrap();
        row.snapshot.straddled = row.snapshot.straddled.saturating_add(row.snapshot.active);
        row.snapshot.active = 0;
        Some(row.snapshot)
    }

    pub fn retire_owner(&mut self, owner: SpanOwner) {
        for row in &mut self.rows {
            if row.as_ref().is_some_and(|existing| existing.owner == owner) {
                *row = None;
            }
        }
    }
}

impl<const ROWS: usize, const OPS: usize> Default for RootGapFileRpcLedger<ROWS, OPS> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{HostedFileRpcMarks, SpanOwner};
    use alloc::vec::Vec;

    fn owner(generation: u64) -> SpanOwner {
        SpanOwner {
            process_index: 3,
            process_generation: generation,
            thread_id: 7,
            thread_generation: 2,
        }
    }

    fn identity(generation: u64, file: u64, irp: u64) -> GapFileRpcIdentity {
        GapFileRpcIdentity {
            process_index: 3,
            process_generation: generation,
            file_id: file,
            device_id: 14,
            irp_id: irp,
            major: 3,
            dispatch: GapFileRpcDispatch::Direct,
        }
    }

    fn marks() -> HostedFileRpcMarks {
        HostedFileRpcMarks {
            entered: 10,
            invoked: 12,
            returned: 24,
            terminal: 27,
            pump_ticks: 8,
            bank_ticks: 3,
        }
    }

    fn begin<const ROWS: usize, const OPS: usize>(
        ledger: &mut RootGapFileRpcLedger<ROWS, OPS>,
        identity: GapFileRpcIdentity,
        entered_at_100ns: u64,
    ) -> GapFileRpcTickets<ROWS> {
        ledger.begin(
            identity,
            Some(identity.process_generation),
            entered_at_100ns,
        )
    }

    fn finish<const ROWS: usize, const OPS: usize>(
        ledger: &mut RootGapFileRpcLedger<ROWS, OPS>,
        tickets: GapFileRpcTickets<ROWS>, identity: GapFileRpcIdentity,
        phases: HostedFileRpcMarks, terminal: u64,
    ) {
        let entered = tickets.iter().flatten().find_map(|ticket| {
            ledger.rows.get(ticket.row)?.as_ref()?.active.get(ticket.operation)?
                .as_ref().map(|active| active.entered_at_100ns)
        }).unwrap_or(terminal);
        ledger.finish(tickets, identity, phases, GapFileRpcWallMarks {
            entered, invoked: entered, returned: terminal, terminal,
        });
    }

    #[test]
    fn exact_file_and_irp_phases_reconcile_inside_one_gap() {
        let mut ledger = RootGapFileRpcLedger::<1, 4>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let first = begin(&mut ledger, identity(5, 101, 201), 110);
        let second = begin(&mut ledger, identity(5, 102, 202), 120);
        finish(&mut ledger, first, identity(5, 101, 201), marks(), 130);
        finish(&mut ledger, second, identity(5, 102, 202), marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.attempted, 2);
        assert_eq!(snap.completed, 2);
        assert_eq!(snap.active, 0);
        assert!(snap.reconciles());
        let entries: Vec<_> = snap.entries.into_iter().flatten().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].identity.irp_id, 201);
        assert_eq!(entries[0].phases.pump, 8);
        assert_eq!(entries[1].identity.file_id, 102);
    }

    #[test]
    fn reused_process_file_and_irp_numbers_cannot_finish_another_observation() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let ticket = begin(&mut ledger, identity(5, 101, 201), 110);
        finish(&mut ledger, ticket, identity(7, 101, 201), marks(), 130);
        finish(&mut ledger, ticket, identity(5, 102, 201), marks(), 140);
        finish(&mut ledger, ticket, identity(5, 101, 202), marks(), 150);
        let mut wrong_device = identity(5, 101, 201);
        wrong_device.device_id = 15;
        finish(&mut ledger, ticket, wrong_device, marks(), 151);
        let mut wrong_major = identity(5, 101, 201);
        wrong_major.major = 4;
        finish(&mut ledger, ticket, wrong_major, marks(), 152);
        let snap = ledger.sample(0, owner(5), 100).unwrap();
        assert_eq!(snap.mismatched, 5);
        assert_eq!(snap.active, 1);
        finish(&mut ledger, ticket, identity(5, 101, 201), marks(), 160);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.completed, 1);
        assert!(snap.reconciles());
    }

    #[test]
    fn crossing_gap_boundaries_is_explicit() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let before = begin(&mut ledger, identity(5, 101, 201), 90);
        finish(&mut ledger, before, identity(5, 101, 201), marks(), 110);
        let still_running = begin(&mut ledger, identity(5, 102, 202), 120);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.straddled, 2);
        assert_eq!(snap.completed, 0);
        assert!(snap.reconciles());
        finish(&mut ledger, still_running, identity(5, 102, 202), marks(), 150);
        assert_eq!(ledger.sample(0, owner(5), 100), None);
    }

    #[test]
    fn queued_redrive_and_direct_dispatch_have_distinct_identity() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let mut queued = identity(5, 101, 201);
        queued.dispatch = GapFileRpcDispatch::QueuedRedrive;
        let ticket = begin(&mut ledger, queued, 110);
        finish(&mut ledger, ticket, identity(5, 101, 201), marks(), 130);
        assert_eq!(ledger.sample(0, owner(5), 100).unwrap().mismatched, 1);
        finish(&mut ledger, ticket, queued, marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(
            snap.entries[0].unwrap().identity.dispatch,
            GapFileRpcDispatch::QueuedRedrive
        );
        assert!(snap.reconciles());
    }

    #[test]
    fn bad_marks_and_capacity_are_accounted_without_fabricated_duration() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let first = begin(&mut ledger, identity(5, 101, 201), 110);
        let overflow = begin(&mut ledger, identity(5, 102, 202), 120);
        let mut invalid = marks();
        invalid.bank_ticks = 9;
        finish(&mut ledger, first, identity(5, 101, 201), invalid, 130);
        finish(&mut ledger, overflow, identity(5, 102, 202), marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.attempted, 2);
        assert_eq!(snap.rejected_marks, 1);
        assert_eq!(snap.capacity_overflow, 1);
        assert_eq!(snap.completed, 0);
        assert!(snap.reconciles());
    }

    #[test]
    fn a_reused_gap_slot_rejects_stale_ticket_and_stamp() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let stale = begin(&mut ledger, identity(5, 101, 201), 110);
        assert!(ledger.retire(0, owner(5), 100).is_some());
        assert!(ledger.arm(0, owner(5), 200));
        finish(&mut ledger, stale, identity(5, 101, 201), marks(), 230);
        assert_eq!(ledger.sample(0, owner(5), 100), None);
        let snap = ledger.retire(0, owner(5), 200).unwrap();
        assert_eq!(snap.attempted, 0);
        assert!(snap.reconciles());
    }

    #[test]
    fn missing_identity_and_clock_stay_unknown() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let mut no_route = identity(5, 101, 201);
        no_route.device_id = 0;
        let missing = begin(&mut ledger, no_route, 110);
        finish(&mut ledger, missing, no_route, marks(), 130);
        let no_clock = begin(&mut ledger, identity(5, 102, 202), 0);
        finish(&mut ledger, no_clock, identity(5, 102, 202), marks(), 130);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.unknown_identity, 1);
        assert_eq!(snap.unknown_clock, 1);
        assert_eq!(snap.completed, 0);
        assert!(snap.reconciles());
    }

    #[test]
    fn yielded_dispatch_is_not_a_completed_rpc_or_a_second_direct_call() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let direct = identity(5, 101, 201);
        let first = begin(&mut ledger, direct, 110);
        ledger.refuse(first, direct, GapFileRpcRefusal::Yielded);
        let mut redrive = direct;
        redrive.dispatch = GapFileRpcDispatch::QueuedRedrive;
        let second = begin(&mut ledger, redrive, 120);
        finish(&mut ledger, second, redrive, marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.yielded, 1);
        assert_eq!(snap.completed, 1);
        assert_eq!(
            snap.entries[0].unwrap().identity.dispatch,
            GapFileRpcDispatch::QueuedRedrive
        );
        assert!(snap.reconciles());
    }

    #[test]
    fn proven_no_entry_does_not_invent_invocation_time() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let identity = identity(5, 101, 201);
        let ticket = begin(&mut ledger, identity, 110);
        ledger.refuse(ticket, identity, GapFileRpcRefusal::NoEntry);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.no_entry, 1);
        assert_eq!(snap.completed, 0);
        assert_eq!(snap.entries, [None]);
        assert!(snap.reconciles());
    }

    #[test]
    fn uncertain_guard_exit_is_not_misreported_as_a_boundary_straddle() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let identity = identity(5, 101, 201);
        let ticket = begin(&mut ledger, identity, 110);
        ledger.refuse(ticket, identity, GapFileRpcRefusal::Incomplete);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.incomplete, 1);
        assert_eq!(snap.straddled, 0);
        assert_eq!(snap.completed, 0);
        assert!(snap.reconciles());
    }

    #[test]
    fn overlapping_rpc_wall_time_is_inclusive_per_irp_and_route() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let first_identity = identity(5, 101, 201);
        let second_identity = identity(5, 101, 202);
        let first = begin(&mut ledger, first_identity, 110);
        let second = begin(&mut ledger, second_identity, 120);
        finish(&mut ledger, first, first_identity, marks(), 140);
        finish(&mut ledger, second, second_identity, marks(), 150);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.entries[0].unwrap().wall_total_100ns, 30);
        assert_eq!(snap.entries[1].unwrap().wall_total_100ns, 30);
        assert_eq!(snap.groups[0].unwrap().wall_total_100ns, 60);
        // Inclusive elapsed time sums to 60, even though the union is only 40.
        assert_eq!(snap.total_wall_100ns, 60);
        assert!(snap.reconciles());
    }

    #[test]
    fn file_origin_keeps_its_own_generation_inside_another_threads_gap() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let origin = GapFileRpcIdentity { process_index: 4, ..identity(9, 101, 201) };
        let ticket = ledger.begin(origin, Some(9), 110);
        finish(&mut ledger, ticket, origin, marks(), 140);
        let stale = ledger.begin(origin, Some(10), 115);
        assert!(stale[0].is_none());
        let exact = identity(5, 101, 202);
        let ticket = begin(&mut ledger, exact, 120);
        ledger.finish(ticket, exact, marks(), GapFileRpcWallMarks {
            entered: 120, invoked: 130, returned: 129, terminal: 140,
        });
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.completed, 1);
        assert_eq!(snap.entries[0].unwrap().identity, origin);
        assert_eq!(snap.groups[0].unwrap().route, origin.route());
        assert_eq!(snap.total_wall_100ns, 30);
        assert_eq!(snap.changed_generation, 1);
        assert_eq!(snap.unknown_clock, 1);
        assert!(snap.reconciles());
    }

    #[test]
    fn reused_operation_slot_requires_its_new_ticket() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let identity = identity(5, 101, 201);
        let stale = begin(&mut ledger, identity, 110);
        ledger.refuse(stale, identity, GapFileRpcRefusal::Yielded);
        let live = begin(&mut ledger, identity, 120);
        finish(&mut ledger, stale, identity, marks(), 130);
        assert_eq!(ledger.sample(0, owner(5), 100).unwrap().active, 1);
        finish(&mut ledger, live, identity, marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.yielded, 1);
        assert_eq!(snap.completed, 1);
        assert!(snap.reconciles());
    }

    #[test]
    fn sequential_irps_reuse_live_capacity_without_losing_phase_totals() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        for irp in 201..211 {
            let exact = identity(5, 101, irp);
            let ticket = begin(&mut ledger, exact, 110);
            finish(&mut ledger, ticket, exact, marks(), 130);
        }
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.attempted, 10);
        assert_eq!(snap.completed, 10);
        assert_eq!(snap.capacity_overflow, 0);
        assert_eq!(snap.groups[0].unwrap().calls, 10);
        assert_eq!(snap.groups[0].unwrap().phases.total, 170);
        assert_eq!(snap.sample_overflow, 8);
        assert_eq!(snap.route_overflow, 0);
        assert!(snap.reconciles());
    }

    #[test]
    fn route_capacity_overflow_retains_unclassified_phase_time() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        for (file, irp) in [(101, 201), (102, 202), (103, 203)] {
            let exact = identity(5, file, irp);
            let ticket = begin(&mut ledger, exact, 110);
            finish(&mut ledger, ticket, exact, marks(), 130);
        }
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.completed, 3);
        assert_eq!(snap.route_overflow, 1);
        assert_eq!(snap.sample_overflow, 1);
        assert_eq!(snap.total_phases.total, 51);
        assert_eq!(snap.route_overflow_phases.total, 17);
        assert!(snap.reconciles());
    }

    #[test]
    fn newer_close_replaces_the_same_owner_gap_without_accepting_its_old_ticket() {
        let mut ledger = RootGapFileRpcLedger::<1, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let old = begin(&mut ledger, identity(5, 101, 201), 110);
        assert!(ledger.arm(0, owner(5), 200));
        finish(&mut ledger, old, identity(5, 101, 201), marks(), 230);
        assert_eq!(ledger.sample(0, owner(5), 100), None);
        let exact = identity(5, 102, 202);
        let current = begin(&mut ledger, exact, 210);
        finish(&mut ledger, current, exact, marks(), 240);
        let snap = ledger.retire(0, owner(5), 200).unwrap();
        assert_eq!(snap.attempted, 1);
        assert_eq!(snap.completed, 1);
        assert!(snap.reconciles());
    }

    #[test]
    fn owner_retirement_discards_only_that_owners_row() {
        let mut ledger = RootGapFileRpcLedger::<2, 1>::new();
        assert!(ledger.arm(0, owner(5), 100));
        assert!(ledger.arm(1, owner(6), 120));
        ledger.retire_owner(owner(5));
        assert_eq!(ledger.sample(0, owner(5), 100), None);
        assert!(ledger.sample(1, owner(6), 120).is_some());
        assert!(ledger.arm(0, owner(7), 140));
    }

    #[test]
    fn hosted_generation_reuse_and_unreadable_generation_cannot_attribute_an_irp() {
        let mut ledger = RootGapFileRpcLedger::<1, 2>::new();
        assert!(ledger.arm(0, owner(5), 100));
        let exact = identity(5, 101, 201);
        let reused = ledger.begin(exact, Some(7), 110);
        let unreadable = ledger.begin(exact, None, 120);
        finish(&mut ledger, reused, exact, marks(), 130);
        finish(&mut ledger, unreadable, exact, marks(), 140);
        let snap = ledger.retire(0, owner(5), 100).unwrap();
        assert_eq!(snap.attempted, 2);
        assert_eq!(snap.changed_generation, 1);
        assert_eq!(snap.unknown_identity, 1);
        assert_eq!(snap.completed, 0);
        assert_eq!(snap.entries, [None, None]);
        assert!(snap.reconciles());
    }
}
