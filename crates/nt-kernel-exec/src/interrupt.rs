//! NT interrupt connection metadata and shared-line arbitration.
//!
//! Driver callbacks are returned to the host as values so no runtime borrow is held while driver
//! code runs. The host reports each ISR's Boolean result back to [`InterruptScan`], which applies
//! the NT5 shared-line rules: level-sensitive lines stop at the first claimant; latched lines scan
//! every handler and repeat the full chain while any handler claims a pass.

use alloc::vec::Vec;
use core::borrow::Borrow;

use crate::interrupt_rundown::{InterruptConnectionLease, InterruptLineDelivery};

/// Compatibility DIRQL used by callers that do not yet supply a platform IRQL.
pub const SYNTHETIC_DIRQL: u8 = 5;

/// Interrupt trigger mode (`KINTERRUPT_MODE`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptMode {
    LevelSensitive,
    Latched,
}

/// Exact `IoConnectInterrupt` policy retained for one interrupt object.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct InterruptConnection {
    pub interrupt: u64,
    pub service_routine: u64,
    pub service_context: u64,
    pub spin_lock: u64,
    pub vector: u32,
    pub irql: u8,
    pub synchronize_irql: u8,
    pub mode: InterruptMode,
    pub share_vector: bool,
    pub affinity: u64,
}

impl InterruptConnection {
    fn valid(self) -> bool {
        self.interrupt != 0
            && self.service_routine != 0
            && self.synchronize_irql >= self.irql
            && self.affinity != 0
    }

    fn ready(self) -> ReadyIsr {
        ReadyIsr {
            service_routine: self.service_routine,
            interrupt: self.interrupt,
            service_context: self.service_context,
            spin_lock: self.spin_lock,
            dirql: self.irql,
            synchronize_irql: self.synchronize_irql,
            mode: self.mode,
            affinity: self.affinity,
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptConnectError {
    InvalidParameter,
    SharingViolation,
    AlreadyConnected,
    OutOfMemory,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptScanBuildError {
    InvalidContract,
    OutOfMemory,
}

/// The Driver Host's connected interrupts, retained in deterministic connection order.
#[derive(Default)]
pub struct InterruptTable {
    interrupts: Vec<InterruptConnection>,
}

impl InterruptTable {
    pub fn new() -> Self {
        Self {
            interrupts: Vec::new(),
        }
    }

    /// Compatibility form for older hosts. New kernel wiring should call [`Self::connect_exact`].
    pub fn connect(
        &mut self,
        ptr: u64,
        service_routine: u64,
        service_context: u64,
        vector: u32,
        dirql: u8,
    ) {
        let _ = self.connect_exact(InterruptConnection {
            interrupt: ptr,
            service_routine,
            service_context,
            spin_lock: 0,
            vector,
            irql: dirql,
            synchronize_irql: dirql,
            mode: InterruptMode::LevelSensitive,
            share_vector: false,
            affinity: 1,
        });
    }

    /// Register the complete `IoConnectInterrupt` contract.
    pub fn connect_exact(
        &mut self,
        connection: InterruptConnection,
    ) -> Result<(), InterruptConnectError> {
        if !connection.valid() {
            return Err(InterruptConnectError::InvalidParameter);
        }
        if self.interrupts.iter().any(|entry| {
            entry.interrupt != connection.interrupt
                && entry.vector == connection.vector
                && (entry.mode != connection.mode
                    || !entry.share_vector
                    || !connection.share_vector)
        }) {
            return Err(InterruptConnectError::SharingViolation);
        }
        if let Some(entry) = self
            .interrupts
            .iter()
            .find(|entry| entry.interrupt == connection.interrupt)
        {
            return if *entry == connection {
                Ok(())
            } else {
                Err(InterruptConnectError::AlreadyConnected)
            };
        }
        self.interrupts
            .try_reserve(1)
            .map_err(|_| InterruptConnectError::OutOfMemory)?;
        self.interrupts.push(connection);
        Ok(())
    }

    /// `IoDisconnectInterrupt[Ex]`.
    pub fn disconnect(&mut self, ptr: u64) {
        self.interrupts.retain(|entry| entry.interrupt != ptr);
    }

    pub fn is_connected(&self, ptr: u64) -> bool {
        self.interrupts.iter().any(|entry| entry.interrupt == ptr)
    }

    pub fn connection(&self, ptr: u64) -> Option<InterruptConnection> {
        self.interrupts
            .iter()
            .copied()
            .find(|entry| entry.interrupt == ptr)
    }

    /// Compatibility lookup for a single-handler host.
    pub fn find_vector(&self, vector: u32) -> Option<(u64, u64, u64, u8)> {
        self.interrupts
            .iter()
            .find(|entry| entry.vector == vector)
            .map(|entry| {
                (
                    entry.service_routine,
                    entry.interrupt,
                    entry.service_context,
                    entry.irql,
                )
            })
    }

    /// Snapshot a vector's ordered ISR chain for invocation without a table borrow.
    pub fn begin_scan(
        &self,
        vector: u32,
    ) -> Result<Option<InterruptScan>, InterruptScanBuildError> {
        let count = self
            .interrupts
            .iter()
            .filter(|entry| entry.vector == vector)
            .count();
        if count == 0 {
            return Ok(None);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| InterruptScanBuildError::OutOfMemory)?;
        entries.extend(
            self.interrupts
                .iter()
                .copied()
                .filter(|entry| entry.vector == vector),
        );
        InterruptScan::try_from_connections(entries).map(Some)
    }
}

/// An ISR ready to run with the complete synchronization contract.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ReadyIsr {
    pub service_routine: u64,
    pub interrupt: u64,
    pub service_context: u64,
    pub spin_lock: u64,
    pub dirql: u8,
    pub synchronize_irql: u8,
    pub mode: InterruptMode,
    pub affinity: u64,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum InterruptScanProgress {
    Continue,
    Complete { claimed: bool, passes: u64 },
}

/// Whether an acknowledged delivery needs one more ISR pass with no new hardware interrupt.
///
/// A latched (edge) line delivers nothing while it is unacknowledged: an edge raised after the
/// scan's last unclaimed pass but before the handler acknowledgement is lost, and a device that
/// keeps its line asserted (the 8042 with a full output buffer) never raises another edge. One
/// post-acknowledgement pass finds that data; an edge after the acknowledgement is delivered
/// normally. A claimed pass therefore always schedules another; an unclaimed one ends. A level
/// line stays asserted while unserviced, so its next delivery is never lost.
pub const fn rescan_after_acknowledgement(mode: InterruptMode, claimed: bool) -> bool {
    matches!(mode, InterruptMode::Latched) && claimed
}

/// Borrow-free NT shared-line scan state.
pub struct InterruptScan {
    entries: Vec<InterruptConnection>,
    mode: InterruptMode,
    cursor: usize,
    pass_claimed: bool,
    ever_claimed: bool,
    passes: u64,
    awaiting_result: bool,
    complete: bool,
}

impl InterruptScan {
    /// Consume an already fallibly allocated ISR-chain snapshot without allocating again.
    pub fn try_from_connections(
        entries: Vec<InterruptConnection>,
    ) -> Result<Self, InterruptScanBuildError> {
        let Some(first) = entries.first().copied() else {
            return Err(InterruptScanBuildError::InvalidContract);
        };
        if !first.valid()
            || entries.iter().enumerate().any(|(index, entry)| {
                !entry.valid()
                    || entry.vector != first.vector
                    || entry.mode != first.mode
                    || (entry.interrupt != first.interrupt
                        && (!entry.share_vector || !first.share_vector))
                    || entries[..index]
                        .iter()
                        .any(|previous| previous.interrupt == entry.interrupt)
            })
        {
            return Err(InterruptScanBuildError::InvalidContract);
        }
        Self::new(entries).ok_or(InterruptScanBuildError::InvalidContract)
    }

    fn new(entries: Vec<InterruptConnection>) -> Option<Self> {
        let mode = entries.first()?.mode;
        debug_assert!(entries.iter().all(|entry| entry.mode == mode));
        Some(Self {
            entries,
            mode,
            cursor: 0,
            pass_claimed: false,
            ever_claimed: false,
            passes: 1,
            awaiting_result: false,
            complete: false,
        })
    }

    /// Return the next ISR. The previous ISR result must be reported first.
    pub fn next_isr(&mut self) -> Option<ReadyIsr> {
        if self.complete || self.awaiting_result {
            return None;
        }
        let entry = self.entries.get(self.cursor).copied()?;
        self.awaiting_result = true;
        Some(entry.ready())
    }

    /// Apply one `KSERVICE_ROUTINE` result and advance the NT scan state.
    pub fn complete_isr(&mut self, claimed: bool) -> InterruptScanProgress {
        if self.complete || !self.awaiting_result {
            return InterruptScanProgress::Complete {
                claimed: self.ever_claimed,
                passes: self.passes,
            };
        }
        self.awaiting_result = false;
        self.pass_claimed |= claimed;
        self.ever_claimed |= claimed;

        if self.mode == InterruptMode::LevelSensitive && claimed {
            self.complete = true;
        } else {
            self.cursor += 1;
            if self.cursor == self.entries.len() {
                if self.mode == InterruptMode::Latched && self.pass_claimed {
                    self.cursor = 0;
                    self.pass_claimed = false;
                    self.passes = self.passes.saturating_add(1);
                } else {
                    self.complete = true;
                }
            }
        }

        if self.complete {
            InterruptScanProgress::Complete {
                claimed: self.ever_claimed,
                passes: self.passes,
            }
        } else {
            InterruptScanProgress::Continue
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetainedInterruptScanError {
    InvalidOwner,
    NoIsrInFlight,
    ServiceAlreadyParked,
    WrongService,
}

enum RetainedScanState<K> {
    Ready,
    Running,
    Parked(K),
    Complete,
}

/// Take the oldest retained row so a fixed retry budget visits each original row once.
/// Reparked rows belong at the tail of the same queue.
pub fn take_next_retained_interrupt_row<T>(rows: &mut Vec<T>) -> Option<T> {
    if rows.is_empty() { None } else { Some(rows.remove(0)) }
}

/// Owns one shared-line scan and its rundown leases across a parked ISR service.
///
/// The caller authenticates the physical route and Reply before resuming with its exact service
/// key. This owner keeps the scan position and leases together; only a completed scan can yield
/// the line delivery and connection leases for hardware acknowledgement and rundown.
#[must_use = "retain the exact line delivery and leases until scan completion"]
pub struct RetainedInterruptScanOwner<K, L = InterruptConnectionLease> {
    delivery: InterruptLineDelivery,
    leases: Vec<L>,
    scan: InterruptScan,
    state: RetainedScanState<K>,
}

impl<K: Eq, L: Borrow<InterruptConnectionLease>> RetainedInterruptScanOwner<K, L> {
    pub fn delivery(&self) -> InterruptLineDelivery { self.delivery }

    pub fn leases(&self) -> &[L] { &self.leases }

    /// Adopt a new scan or one with an ISR already entered by the native line dispatcher.
    /// Validation failure returns the delivery, leases and scan to the caller for explicit
    /// quarantine or release; a live lease is not dropped on a route mismatch.
    pub fn new(
        delivery: InterruptLineDelivery,
        leases: Vec<L>,
        scan: InterruptScan,
    ) -> Result<
        Self,
        (
            RetainedInterruptScanError,
            InterruptLineDelivery,
            Vec<L>,
            InterruptScan,
        ),
    > {
        let initial = scan.cursor == 0 && !scan.awaiting_result && scan.passes == 1;
        let entered = scan.awaiting_result && scan.cursor < scan.entries.len();
        if delivery.sequence == 0
            || delivery.identity.generation == 0
            || !(initial || entered)
            || scan.complete
            || scan.passes == 0
            || leases.len() != scan.entries.len()
            || leases.iter().zip(&scan.entries).any(|(lease, entry)| {
                let lease = lease.borrow();
                lease.sequence == 0
                    || lease.identity.owner_domain == 0
                    || lease.identity.owner_cookie == 0
                    || lease.identity.grant_generation == 0
                    || lease.identity.connection_id != entry.interrupt
            })
        {
            return Err((
                RetainedInterruptScanError::InvalidOwner,
                delivery,
                leases,
                scan,
            ));
        }
        Ok(Self {
            delivery,
            leases,
            scan,
            state: if entered {
                RetainedScanState::Running
            } else {
                RetainedScanState::Ready
            },
        })
    }

    pub fn next_isr(&mut self) -> Option<ReadyIsr> {
        if !matches!(&self.state, RetainedScanState::Ready) {
            return None;
        }
        let ready = self.scan.next_isr()?;
        self.state = RetainedScanState::Running;
        Some(ready)
    }

    pub fn park_current(&mut self, key: K) -> Result<(), RetainedInterruptScanError> {
        match &self.state {
            RetainedScanState::Running => {
                self.state = RetainedScanState::Parked(key);
                Ok(())
            }
            RetainedScanState::Parked(_) => Err(RetainedInterruptScanError::ServiceAlreadyParked),
            _ => Err(RetainedInterruptScanError::NoIsrInFlight),
        }
    }

    /// A gate release may wake the same entered ISR only for a new gate owner to win the CAS.
    /// Replace the old service key with the new begun service without reporting an ISR result.
    pub fn rekey_parked(&mut self, old: K, new: K) -> Result<(), RetainedInterruptScanError> {
        match &mut self.state {
            RetainedScanState::Parked(held) if *held == old && old != new => {
                *held = new;
                Ok(())
            }
            RetainedScanState::Parked(held) if *held == old => {
                Err(RetainedInterruptScanError::ServiceAlreadyParked)
            }
            RetainedScanState::Parked(_) => Err(RetainedInterruptScanError::WrongService),
            _ => Err(RetainedInterruptScanError::NoIsrInFlight),
        }
    }

    pub fn resume_current(
        &mut self,
        key: K,
        claimed: bool,
    ) -> Result<InterruptScanProgress, RetainedInterruptScanError> {
        match &self.state {
            RetainedScanState::Parked(held) if held == &key => self.complete_result(claimed),
            RetainedScanState::Parked(_) => Err(RetainedInterruptScanError::WrongService),
            _ => Err(RetainedInterruptScanError::NoIsrInFlight),
        }
    }

    pub fn complete_current(
        &mut self,
        claimed: bool,
    ) -> Result<InterruptScanProgress, RetainedInterruptScanError> {
        if !matches!(&self.state, RetainedScanState::Running) {
            return Err(RetainedInterruptScanError::NoIsrInFlight);
        }
        self.complete_result(claimed)
    }

    fn complete_result(
        &mut self,
        claimed: bool,
    ) -> Result<InterruptScanProgress, RetainedInterruptScanError> {
        let progress = self.scan.complete_isr(claimed);
        self.state = if matches!(progress, InterruptScanProgress::Complete { .. }) {
            RetainedScanState::Complete
        } else {
            RetainedScanState::Ready
        };
        Ok(progress)
    }

    /// Consume the completed owner; an unfinished owner is returned intact to its caller.
    pub fn finish(self) -> Result<(InterruptLineDelivery, Vec<L>), Self> {
        if matches!(&self.state, RetainedScanState::Complete) {
            Ok((self.delivery, self.leases))
        } else {
            Err(self)
        }
    }

    /// Return a resumed scan to the normal line dispatcher after recording its ISR result.
    /// A parked or running ISR keeps the delivery and every lease.
    pub fn into_ready_parts(self) -> Result<(InterruptLineDelivery, Vec<L>, InterruptScan), Self> {
        if matches!(&self.state, RetainedScanState::Ready) {
            Ok((self.delivery, self.leases, self.scan))
        } else {
            Err(self)
        }
    }

    /// After the physical worker and line are quarantined, return the exact delivery and
    /// leases to the caller's durable quarantine row. The scan is discarded without reporting
    /// an ISR result; this method must never be used for a live completion or ACK.
    pub fn into_quarantine_parts(self) -> (InterruptLineDelivery, Vec<L>) {
        (self.delivery, self.leases)
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    /// Boot 44463332736: the mouse burst ended with a claimed scan, then one unclaimed
    /// ("Spurious i8042 mouse interrupt") pass and the acknowledgement. Bytes that arrived in
    /// that window raised their edge while the line was unacknowledged, and IRQ12 (with IRQ1,
    /// which shares the 8042 output buffer) never fired again.
    #[test]
    fn an_edge_lost_before_acknowledgement_is_recovered_by_one_post_ack_pass() {
        use super::{rescan_after_acknowledgement, InterruptMode};
        // Model: `buffered` bytes are waiting; an edge is delivered only after an ack and only
        // when new data arrives then. The ISR consumes one byte per claimed call.
        fn run(rescan: bool) -> u32 {
            let mut buffered = 1u32; // arrived between the unclaimed pass and the ack
            let mut deliveries = 0;
            let mut pending = rescan_after_acknowledgement(InterruptMode::Latched, true) && rescan;
            while pending && deliveries < 8 {
                deliveries += 1;
                let claimed = buffered != 0;
                if claimed { buffered -= 1; }
                pending = rescan && rescan_after_acknowledgement(InterruptMode::Latched, claimed);
            }
            buffered
        }
        assert_eq!(run(false), 1, "without the post-ack pass the byte is stranded forever");
        assert_eq!(run(true), 0);
        assert!(!rescan_after_acknowledgement(InterruptMode::Latched, false));
        assert!(!rescan_after_acknowledgement(InterruptMode::LevelSensitive, true));
    }

    use super::*;

    fn connection(ptr: u64, mode: InterruptMode, shared: bool) -> InterruptConnection {
        InterruptConnection {
            interrupt: ptr,
            service_routine: ptr + 1,
            service_context: ptr + 2,
            spin_lock: ptr + 3,
            vector: 0x30,
            irql: 5,
            synchronize_irql: 6,
            mode,
            share_vector: shared,
            affinity: 1,
        }
    }

    #[test]
    fn connect_find_disconnect_retains_exact_policy() {
        let mut table = InterruptTable::new();
        let exact = connection(0x1000, InterruptMode::LevelSensitive, false);
        table.connect_exact(exact).unwrap();
        assert_eq!(table.connection(0x1000), Some(exact));
        assert_eq!(table.find_vector(0x30), Some((0x1001, 0x1000, 0x1002, 5)));
        table.disconnect(0x1000);
        assert!(!table.is_connected(0x1000));
        assert!(table.find_vector(0x30).is_none());
    }

    #[test]
    fn rejects_incompatible_shared_line_contracts() {
        let mut table = InterruptTable::new();
        table
            .connect_exact(connection(1, InterruptMode::LevelSensitive, true))
            .unwrap();
        assert_eq!(
            table.connect_exact(connection(2, InterruptMode::Latched, true)),
            Err(InterruptConnectError::SharingViolation)
        );
        assert_eq!(
            table.connect_exact(connection(2, InterruptMode::LevelSensitive, false)),
            Err(InterruptConnectError::SharingViolation)
        );
    }

    #[test]
    fn connected_identity_allows_only_exact_idempotent_replay() {
        let mut table = InterruptTable::new();
        let exact = connection(1, InterruptMode::LevelSensitive, false);
        table.connect_exact(exact).unwrap();
        assert_eq!(table.connect_exact(exact), Ok(()));
        let mut changed = exact;
        changed.service_context += 1;
        assert_eq!(
            table.connect_exact(changed),
            Err(InterruptConnectError::AlreadyConnected)
        );
        assert_eq!(table.connection(1), Some(exact));
    }

    #[test]
    fn level_scan_stops_at_first_claimant() {
        let mut table = InterruptTable::new();
        for ptr in [1, 2, 3] {
            table
                .connect_exact(connection(ptr, InterruptMode::LevelSensitive, true))
                .unwrap();
        }
        let mut scan = table.begin_scan(0x30).unwrap().unwrap();
        assert_eq!(scan.next_isr().unwrap().interrupt, 1);
        assert_eq!(scan.complete_isr(false), InterruptScanProgress::Continue);
        assert_eq!(scan.next_isr().unwrap().interrupt, 2);
        assert_eq!(
            scan.complete_isr(true),
            InterruptScanProgress::Complete {
                claimed: true,
                passes: 1
            }
        );
        assert!(scan.next_isr().is_none());
    }

    #[test]
    fn latched_scan_repeats_until_a_full_pass_is_unclaimed() {
        let mut table = InterruptTable::new();
        for ptr in [1, 2] {
            table
                .connect_exact(connection(ptr, InterruptMode::Latched, true))
                .unwrap();
        }
        let mut scan = table.begin_scan(0x30).unwrap().unwrap();
        let results = [(1, true), (2, false), (1, false), (2, false)];
        for (index, (interrupt, claimed)) in results.into_iter().enumerate() {
            assert_eq!(scan.next_isr().unwrap().interrupt, interrupt);
            let progress = scan.complete_isr(claimed);
            if index + 1 == results.len() {
                assert_eq!(
                    progress,
                    InterruptScanProgress::Complete {
                        claimed: true,
                        passes: 2
                    }
                );
            } else {
                assert_eq!(progress, InterruptScanProgress::Continue);
            }
        }
    }
}
