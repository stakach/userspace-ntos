//! Host-side mechanism slots for user processes.
//!
//! `nt-process` owns NT policy objects (EPROCESS/ETHREAD and handles). A seL4 host still needs a
//! small trusted table that maps those PIDs/TIDs to mechanism slots and fault badges. Mechanism
//! mapping is cap-free and allocation-free; delayed process-object deletion has a fallible growable
//! ledger so a retained handle cannot consume an execution slot indefinitely.

use alloc::vec::Vec;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MechanismError {
    SlotOutOfRange,
    SlotOccupied,
    DuplicatePid,
    DuplicateTid,
    DuplicateBadge,
    InvalidIdentity,
    InvalidBadge,
    StaleIdentity,
    InsufficientResources,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessMechanism {
    pub pi: usize,
    pub pid: u32,
    pub main_tid: u32,
    pub top_badge: u64,
    pub generation: u64,
}

#[cfg(test)]
#[path = "process_deletion_rundown_tests.rs"]
mod process_deletion_rundown_tests;

/// Exact hosted-process identity retained while Object Manager references drain after Ps exit.
///
/// A process index can be reused after execution retirement while final object deletion waits for
/// external references, so neither `pi` nor PID alone is a safe retry key. The generation is the
/// process-host publication token and fences a late retry from a replacement in the same slot.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct ProcessDeletionCandidate {
    pub pi: usize,
    pub pid: u32,
    pub generation: u64,
    /// The process published provider-owned EPROCESS/ETHREAD backing that must be finalized after
    /// canonical lookup withdrawal and before final Process retirement. False means no provider
    /// destructor is part of this identity.
    pub provider_objects: bool,
    /// The broker acknowledged this exact process's endpoint rundown. Subsequent reference
    /// barriers retain that fact without re-entering the broker.
    pub lpc_rundown_acknowledged: bool,
    pub phase: ProcessDeletionPhase,
    /// Payload returned exactly once by final Process retirement. Zero means that no external
    /// reference of that kind remains to be returned by the executive.
    pub pending_primary_token: u32,
    pub pending_exception_port: u64,
    pub deleted_threads: usize,
}

/// Monotonic phases of the hosted mechanism work surrounding the Object Manager delete procedure.
/// A retry resumes only the current phase; it never re-enters an earlier destructive operation.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum ProcessDeletionPhase {
    #[default]
    AwaitingExecutionQuiescence = 0,
    ReclaimingVm = 1,
    RetiringExecution = 2,
    AwaitingReferences = 3,
    DeletingProcessObject = 4,
    FinalizingProviderObjects = 5,
    ReleasingExecutiveReferences = 6,
    Complete = 7,
}

impl ProcessDeletionPhase {
    pub const fn next(self) -> Option<Self> {
        match self {
            Self::AwaitingExecutionQuiescence => Some(Self::ReclaimingVm),
            Self::ReclaimingVm => Some(Self::RetiringExecution),
            Self::RetiringExecution => Some(Self::AwaitingReferences),
            Self::AwaitingReferences => Some(Self::DeletingProcessObject),
            Self::DeletingProcessObject => Some(Self::FinalizingProviderObjects),
            Self::FinalizingProviderObjects => Some(Self::ReleasingExecutiveReferences),
            Self::ReleasingExecutiveReferences => Some(Self::Complete),
            Self::Complete => None,
        }
    }
}

impl ProcessDeletionCandidate {
    pub const fn empty() -> Self {
        Self {
            pi: 0,
            pid: 0,
            generation: 0,
            provider_objects: false,
            lpc_rundown_acknowledged: false,
            phase: ProcessDeletionPhase::AwaitingExecutionQuiescence,
            pending_primary_token: 0,
            pending_exception_port: 0,
            deleted_threads: 0,
        }
    }

    pub const fn from_mechanism(mechanism: ProcessMechanism, provider_objects: bool) -> Self {
        Self {
            pi: mechanism.pi,
            pid: mechanism.pid,
            generation: mechanism.generation,
            provider_objects,
            lpc_rundown_acknowledged: false,
            phase: ProcessDeletionPhase::AwaitingExecutionQuiescence,
            pending_primary_token: 0,
            pending_exception_port: 0,
            deleted_threads: 0,
        }
    }

    pub const fn is_live(self) -> bool {
        self.pid != 0
    }

    pub const fn matches_mechanism(self, mechanism: ProcessMechanism) -> bool {
        self.pi == mechanism.pi
            && self.pid == mechanism.pid
            && self.generation == mechanism.generation
    }

    pub const fn same_identity(self, other: Self) -> bool {
        self.pi == other.pi
            && self.pid == other.pid
            && self.generation == other.generation
            && self.provider_objects == other.provider_objects
    }
}

/// Exact final-deletion retry owners. A dead process object can outlive the execution slot that
/// hosted it, so the retry ledger is independent of the bounded pi-indexed mechanism table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessDeletionCandidateTable<const N: usize> {
    records: Vec<ProcessDeletionCandidate>,
    /// Processes whose deletion is being worked on right now. Closing a process's handles can ask
    /// for its deletion again; that request must not run past the attempt it came from.
    attempts: Vec<(usize, u32, u64)>,
}

impl<const N: usize> Default for ProcessDeletionCandidateTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> ProcessDeletionCandidateTable<N> {
    pub const fn new() -> Self {
        Self { records: Vec::new(), attempts: Vec::new() }
    }

    /// Reset only an empty table. Live retry owners must pass exact final removal or untouched
    /// stale-candidate discard; a bulk reset cannot prove either condition.
    pub fn clear(&mut self) -> Result<(), MechanismError> {
        if !self.records.is_empty() {
            return Err(MechanismError::SlotOccupied);
        }
        Ok(())
    }

    /// Reserve retry-owner storage before an effect that may publish a new process identity.
    /// Failure never changes existing candidates or their once-only receipts.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), MechanismError> {
        // Every record can have one attempt, so starting one never needs memory.
        let attempts = (self.records.len() - self.attempts.len()).saturating_add(additional);
        self.records
            .try_reserve(additional)
            .and_then(|()| self.attempts.try_reserve(attempts))
            .map_err(|_| MechanismError::InsufficientResources)
    }

    /// Start the only attempt at this exact deletion. `Ok(false)` means one is already running;
    /// the record stays queued for the next pass.
    pub fn begin_attempt(
        &mut self,
        candidate: ProcessDeletionCandidate,
    ) -> Result<bool, MechanismError> {
        self.record_mut(candidate)?;
        let key = (candidate.pi, candidate.pid, candidate.generation);
        if self.attempts.contains(&key) {
            return Ok(false);
        }
        self.attempts.push(key);
        Ok(true)
    }

    /// End the attempt `begin_attempt` started, whatever progress its record made.
    pub fn end_attempt(&mut self, pi: usize, pid: u32, generation: u64) {
        self.attempts.retain(|key| *key != (pi, pid, generation));
    }

    fn record_mut(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<&mut ProcessDeletionCandidate, MechanismError> {
        if expected.pi >= N {
            return Err(MechanismError::SlotOutOfRange);
        }
        let Some(record) = self.records.iter_mut().find(|record| {
            record.pi == expected.pi
                && record.pid == expected.pid
                && record.generation == expected.generation
        }) else {
            return Err(MechanismError::StaleIdentity);
        };
        if *record != expected {
            return Err(MechanismError::StaleIdentity);
        }
        Ok(record)
    }

    /// Queue a fresh exact identity. `Ok(false)` means that identity was already pending;
    /// requeueing its fresh snapshot never resets ongoing work.
    pub fn queue(&mut self, candidate: ProcessDeletionCandidate) -> Result<bool, MechanismError> {
        if candidate.pi >= N {
            return Err(MechanismError::SlotOutOfRange);
        }
        if candidate.pid == 0
            || candidate.generation == 0
            || candidate.lpc_rundown_acknowledged
            || candidate.phase != ProcessDeletionPhase::AwaitingExecutionQuiescence
            || candidate.pending_primary_token != 0
            || candidate.pending_exception_port != 0
            || candidate.deleted_threads != 0
        {
            return Err(MechanismError::InvalidIdentity);
        }
        if let Some(existing) = self.records.iter().find(|record| {
            record.pi == candidate.pi
                && record.pid == candidate.pid
                && record.generation == candidate.generation
        }) {
            return if existing.same_identity(candidate) {
                Ok(false)
            } else {
                Err(MechanismError::SlotOccupied)
            };
        }
        self.try_reserve(1)?;
        self.records.push(candidate);
        Ok(true)
    }

    /// Record successful broker rundown without advancing past outstanding process references.
    /// The caller must hold the actual acknowledgement; stale snapshots never erase progress.
    pub fn acknowledge_lpc_rundown_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        if expected.phase != ProcessDeletionPhase::AwaitingExecutionQuiescence
            || expected.lpc_rundown_acknowledged
        {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.lpc_rundown_acknowledged = true;
        Ok(*slot)
    }

    /// Advance one exact live candidate by one phase. Skips, regressions, and stale snapshots are
    /// rejected so executive retry code cannot describe partially completed work as not started.
    pub fn advance_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        let Some(next) = expected.phase.next() else {
            return Err(MechanismError::InvalidIdentity);
        };
        if expected.phase == ProcessDeletionPhase::RetiringExecution
            || expected.phase == ProcessDeletionPhase::DeletingProcessObject
            || expected.phase == ProcessDeletionPhase::FinalizingProviderObjects
            || (expected.phase == ProcessDeletionPhase::ReleasingExecutiveReferences
                && (expected.pending_primary_token != 0 || expected.pending_exception_port != 0))
        {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.phase = next;
        Ok(*slot)
    }

    /// Record the once-only release of the exact VM, image, badge, and execution mechanism.
    /// The old Ps object may still be retained by external process and thread handles.
    pub fn record_execution_retirement_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        if expected.phase != ProcessDeletionPhase::RetiringExecution {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.phase = ProcessDeletionPhase::AwaitingReferences;
        Ok(*slot)
    }

    /// Record canonical lookup withdrawal while the caller retains the PM retirement ticket.
    /// Provider objects must finalize before that ticket may yield external-reference ownership.
    /// This is the only transition out of `DeletingProcessObject`.
    pub fn record_process_object_withdrawal_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        if expected.phase != ProcessDeletionPhase::DeletingProcessObject {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.phase = ProcessDeletionPhase::FinalizingProviderObjects;
        Ok(*slot)
    }

    /// Commit the exact output of finalized PM retirement after provider finalization and enter
    /// external-reference release. This is the only transition out of `FinalizingProviderObjects`.
    pub fn record_process_object_deletion_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
        primary_token: u32,
        exception_port: u64,
        deleted_threads: usize,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        if expected.phase != ProcessDeletionPhase::FinalizingProviderObjects {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.pending_primary_token = primary_token;
        slot.pending_exception_port = exception_port;
        slot.deleted_threads = deleted_threads;
        slot.phase = ProcessDeletionPhase::ReleasingExecutiveReferences;
        Ok(*slot)
    }

    pub fn release_primary_token_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.external_reference_slot_exact(expected)?;
        if slot.pending_primary_token == 0 {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.pending_primary_token = 0;
        Ok(*slot)
    }

    pub fn release_exception_port_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let slot = self.external_reference_slot_exact(expected)?;
        if slot.pending_exception_port == 0 {
            return Err(MechanismError::InvalidIdentity);
        }
        slot.pending_exception_port = 0;
        Ok(*slot)
    }

    fn external_reference_slot_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<&mut ProcessDeletionCandidate, MechanismError> {
        let slot = self.record_mut(expected)?;
        if expected.phase != ProcessDeletionPhase::ReleasingExecutiveReferences {
            return Err(MechanismError::InvalidIdentity);
        }
        Ok(slot)
    }

    /// Legacy pi lookup is valid only while that execution slot has one deletion owner.
    /// Callers that admit replacement processes must use `get_exact` or `iter` instead.
    pub fn get(&self, pi: usize) -> Option<ProcessDeletionCandidate> {
        let mut matches = self.records.iter().filter(|record| record.pi == pi);
        let only = *matches.next()?;
        matches.next().is_none().then_some(only)
    }

    pub fn get_exact(&self, pi: usize, pid: u32, generation: u64) -> Option<ProcessDeletionCandidate> {
        self.records.iter().copied().find(|record| {
            record.pi == pi && record.pid == pid && record.generation == generation
        })
    }

    pub fn iter(&self) -> impl Iterator<Item = ProcessDeletionCandidate> + '_ {
        self.records.iter().copied()
    }

    /// Discard an untouched candidate or remove a fully retired mechanism. Intermediate phases
    /// retain VM, PM, provider, or external-reference work even when their payload is still zero.
    pub fn remove_exact(
        &mut self,
        expected: ProcessDeletionCandidate,
    ) -> Result<ProcessDeletionCandidate, MechanismError> {
        let removed = *self.record_mut(expected)?;
        if expected.pending_primary_token != 0
            || expected.pending_exception_port != 0
            || !matches!(
                expected.phase,
                ProcessDeletionPhase::AwaitingExecutionQuiescence | ProcessDeletionPhase::Complete
            )
            || (expected.phase == ProcessDeletionPhase::AwaitingExecutionQuiescence
                && (expected.deleted_threads != 0 || expected.lpc_rundown_acknowledged))
        {
            return Err(MechanismError::InvalidIdentity);
        }
        let index = self.records.iter().position(|record| *record == expected)
            .expect("exact deletion owner remained stable during serialized removal");
        self.records.remove(index);
        Ok(removed)
    }

    pub fn live_len(&self) -> usize {
        self.records.len()
    }
}

impl ProcessMechanism {
    pub const fn empty() -> Self {
        Self {
            pi: 0,
            pid: 0,
            main_tid: 0,
            top_badge: 0,
            generation: 0,
        }
    }

    pub const fn is_live(self) -> bool {
        self.pid != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessMechanismTable<const N: usize> {
    slots: [ProcessMechanism; N],
}

impl<const N: usize> Default for ProcessMechanismTable<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ThreadMechanismKind {
    Main,
    Pool { slot: usize },
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ThreadMechanism {
    pub pi: usize,
    pub tid: u32,
    pub kind: ThreadMechanismKind,
}

impl ThreadMechanism {
    pub const fn empty() -> Self {
        Self {
            pi: 0,
            tid: 0,
            kind: ThreadMechanismKind::Main,
        }
    }

    pub const fn is_live(self) -> bool {
        self.tid != 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadMechanismTable<const P: usize, const S: usize> {
    main: [ThreadMechanism; P],
    pool: [[ThreadMechanism; S]; P],
}

impl<const P: usize, const S: usize> Default for ThreadMechanismTable<P, S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const P: usize, const S: usize> ThreadMechanismTable<P, S> {
    pub const fn new() -> Self {
        Self {
            main: [ThreadMechanism::empty(); P],
            pool: [[ThreadMechanism::empty(); S]; P],
        }
    }

    pub fn clear(&mut self) {
        for slot in self.main.iter_mut() {
            *slot = ThreadMechanism::empty();
        }
        for slots in self.pool.iter_mut() {
            for slot in slots.iter_mut() {
                *slot = ThreadMechanism::empty();
            }
        }
    }

    pub fn claim_main(&mut self, pi: usize, tid: u32) -> Result<ThreadMechanism, MechanismError> {
        if pi >= P {
            return Err(MechanismError::SlotOutOfRange);
        }
        if tid == 0 {
            return Err(MechanismError::InvalidIdentity);
        }
        if self.main[pi].is_live() {
            return Err(MechanismError::SlotOccupied);
        }
        if self.get_by_tid(tid).is_some() {
            return Err(MechanismError::DuplicateTid);
        }

        let mechanism = ThreadMechanism {
            pi,
            tid,
            kind: ThreadMechanismKind::Main,
        };
        self.main[pi] = mechanism;
        Ok(mechanism)
    }

    pub fn claim_pool(
        &mut self,
        pi: usize,
        slot: usize,
        tid: u32,
    ) -> Result<ThreadMechanism, MechanismError> {
        if pi >= P || slot >= S {
            return Err(MechanismError::SlotOutOfRange);
        }
        if tid == 0 {
            return Err(MechanismError::InvalidIdentity);
        }
        if self.pool[pi][slot].is_live() {
            return Err(MechanismError::SlotOccupied);
        }
        if self.get_by_tid(tid).is_some() {
            return Err(MechanismError::DuplicateTid);
        }

        let mechanism = ThreadMechanism {
            pi,
            tid,
            kind: ThreadMechanismKind::Pool { slot },
        };
        self.pool[pi][slot] = mechanism;
        Ok(mechanism)
    }

    pub fn release_main(&mut self, pi: usize) -> Option<ThreadMechanism> {
        let slot = self.main.get_mut(pi)?;
        if !slot.is_live() {
            return None;
        }
        let previous = *slot;
        *slot = ThreadMechanism::empty();
        Some(previous)
    }

    pub fn release_pool(&mut self, pi: usize, pool_slot: usize) -> Option<ThreadMechanism> {
        let slot = self.pool.get_mut(pi)?.get_mut(pool_slot)?;
        if !slot.is_live() {
            return None;
        }
        let previous = *slot;
        *slot = ThreadMechanism::empty();
        Some(previous)
    }

    pub fn release_tid(&mut self, tid: u32) -> Option<ThreadMechanism> {
        let mechanism = self.get_by_tid(tid)?;
        match mechanism.kind {
            ThreadMechanismKind::Main => self.release_main(mechanism.pi),
            ThreadMechanismKind::Pool { slot } => self.release_pool(mechanism.pi, slot),
        }
    }

    pub fn main_for_pi(&self, pi: usize) -> Option<ThreadMechanism> {
        self.main.get(pi).copied().filter(|slot| slot.is_live())
    }

    pub fn pool_for_slot(&self, pi: usize, pool_slot: usize) -> Option<ThreadMechanism> {
        self.pool
            .get(pi)?
            .get(pool_slot)
            .copied()
            .filter(|slot| slot.is_live())
    }

    pub fn main_tid_for_pi(&self, pi: usize) -> Option<u32> {
        self.main_for_pi(pi).map(|slot| slot.tid)
    }

    pub fn pool_tid_for_slot(&self, pi: usize, pool_slot: usize) -> Option<u32> {
        self.pool_for_slot(pi, pool_slot).map(|slot| slot.tid)
    }

    pub fn get_by_tid(&self, tid: u32) -> Option<ThreadMechanism> {
        (tid != 0).then_some(())?;
        for slot in self.main.iter() {
            if slot.tid == tid {
                return Some(*slot);
            }
        }
        for process in self.pool.iter() {
            for slot in process.iter() {
                if slot.tid == tid {
                    return Some(*slot);
                }
            }
        }
        None
    }

    pub fn pi_for_tid(&self, tid: u32) -> Option<usize> {
        self.get_by_tid(tid).map(|slot| slot.pi)
    }

    pub fn pool_slot_for_tid(&self, tid: u32) -> Option<(usize, usize)> {
        let mechanism = self.get_by_tid(tid)?;
        match mechanism.kind {
            ThreadMechanismKind::Main => None,
            ThreadMechanismKind::Pool { slot } => Some((mechanism.pi, slot)),
        }
    }

    pub fn live_len(&self) -> usize {
        let main = self.main.iter().filter(|slot| slot.is_live()).count();
        let pool = self
            .pool
            .iter()
            .flat_map(|slots| slots.iter())
            .filter(|slot| slot.is_live())
            .count();
        main + pool
    }
}

impl<const N: usize> ProcessMechanismTable<N> {
    pub const fn new() -> Self {
        Self {
            slots: [ProcessMechanism::empty(); N],
        }
    }

    pub fn clear(&mut self) {
        for slot in self.slots.iter_mut() {
            *slot = ProcessMechanism::empty();
        }
    }

    fn validate_identity(
        &self,
        pi: usize,
        pid: u32,
        main_tid: u32,
        top_badge: u64,
        generation: u64,
    ) -> Result<(), MechanismError> {
        if pi >= N {
            return Err(MechanismError::SlotOutOfRange);
        }
        if pid == 0 || main_tid == 0 || generation == 0 {
            return Err(MechanismError::InvalidIdentity);
        }
        if top_badge >= u64::BITS as u64 {
            return Err(MechanismError::InvalidBadge);
        }
        Ok(())
    }

    pub fn claim(
        &mut self,
        pi: usize,
        pid: u32,
        main_tid: u32,
        top_badge: u64,
        generation: u64,
    ) -> Result<ProcessMechanism, MechanismError> {
        self.validate_identity(pi, pid, main_tid, top_badge, generation)?;
        if self.slots[pi].is_live() {
            return Err(MechanismError::SlotOccupied);
        }
        if self.pi_for_pid(pid).is_some() {
            return Err(MechanismError::DuplicatePid);
        }
        if self.pi_for_tid(main_tid).is_some() {
            return Err(MechanismError::DuplicateTid);
        }
        if self.pi_for_badge(top_badge).is_some() {
            return Err(MechanismError::DuplicateBadge);
        }

        let mechanism = ProcessMechanism {
            pi,
            pid,
            main_tid,
            top_badge,
            generation,
        };
        self.slots[pi] = mechanism;
        Ok(mechanism)
    }

    pub fn claim_or_get(
        &mut self,
        pi: usize,
        pid: u32,
        main_tid: u32,
        top_badge: u64,
        generation: u64,
    ) -> Result<ProcessMechanism, MechanismError> {
        self.validate_identity(pi, pid, main_tid, top_badge, generation)?;
        let requested = ProcessMechanism {
            pi,
            pid,
            main_tid,
            top_badge,
            generation,
        };
        if let Some(existing) = self.get(pi) {
            return if existing == requested {
                Ok(existing)
            } else {
                Err(MechanismError::SlotOccupied)
            };
        }
        self.claim(pi, pid, main_tid, top_badge, generation)
    }

    pub fn release_pi(&mut self, pi: usize) -> Option<ProcessMechanism> {
        let slot = self.slots.get_mut(pi)?;
        if !slot.is_live() {
            return None;
        }
        let previous = *slot;
        *slot = ProcessMechanism::empty();
        Some(previous)
    }

    pub fn release_exact(
        &mut self,
        expected: ProcessMechanism,
    ) -> Result<ProcessMechanism, MechanismError> {
        let current = self
            .get(expected.pi)
            .ok_or(MechanismError::InvalidIdentity)?;
        if current != expected {
            return Err(MechanismError::StaleIdentity);
        }
        self.release_pi(expected.pi)
            .ok_or(MechanismError::InvalidIdentity)
    }

    pub fn get(&self, pi: usize) -> Option<ProcessMechanism> {
        self.slots.get(pi).copied().filter(|slot| slot.is_live())
    }

    pub fn pid_for_pi(&self, pi: usize) -> Option<u32> {
        self.get(pi).map(|slot| slot.pid)
    }

    pub fn main_tid_for_pi(&self, pi: usize) -> Option<u32> {
        self.get(pi).map(|slot| slot.main_tid)
    }

    pub fn badge_for_pi(&self, pi: usize) -> Option<u64> {
        self.get(pi).map(|slot| slot.top_badge)
    }

    pub fn pi_for_pid(&self, pid: u32) -> Option<usize> {
        (pid != 0).then_some(())?;
        self.slots
            .iter()
            .find(|slot| slot.pid == pid)
            .map(|slot| slot.pi)
    }

    pub fn pi_for_tid(&self, tid: u32) -> Option<usize> {
        (tid != 0).then_some(())?;
        self.slots
            .iter()
            .find(|slot| slot.main_tid == tid)
            .map(|slot| slot.pi)
    }

    pub fn pi_for_badge(&self, badge: u64) -> Option<usize> {
        self.slots
            .iter()
            .find(|slot| slot.is_live() && slot.top_badge == badge)
            .map(|slot| slot.pi)
    }

    pub fn live_badge_mask(&self) -> u64 {
        self.slots
            .iter()
            .filter(|slot| slot.is_live())
            .fold(0, |mask, slot| mask | (1u64 << slot.top_badge))
    }

    pub fn live_len(&self) -> usize {
        self.slots.iter().filter(|slot| slot.is_live()).count()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn claim_indexes_by_pid_tid_and_badge() {
        let mut table = ProcessMechanismTable::<4>::new();
        let slot = table.claim(1, 12, 20, 2, 1).unwrap();
        assert_eq!(
            slot,
            ProcessMechanism {
                pi: 1,
                pid: 12,
                main_tid: 20,
                top_badge: 2,
                generation: 1,
            }
        );
        assert_eq!(table.pid_for_pi(1), Some(12));
        assert_eq!(table.main_tid_for_pi(1), Some(20));
        assert_eq!(table.badge_for_pi(1), Some(2));
        assert_eq!(table.pi_for_pid(12), Some(1));
        assert_eq!(table.pi_for_tid(20), Some(1));
        assert_eq!(table.pi_for_badge(2), Some(1));
        assert_eq!(table.live_badge_mask(), 1 << 2);
    }

    #[test]
    fn claim_rejects_collisions() {
        let mut table = ProcessMechanismTable::<4>::new();
        table.claim(1, 12, 20, 2, 1).unwrap();
        assert_eq!(
            table.claim(1, 13, 21, 4, 2),
            Err(MechanismError::SlotOccupied)
        );
        assert_eq!(
            table.claim(2, 12, 21, 4, 2),
            Err(MechanismError::DuplicatePid)
        );
        assert_eq!(
            table.claim(2, 13, 20, 4, 2),
            Err(MechanismError::DuplicateTid)
        );
        assert_eq!(
            table.claim(2, 13, 21, 2, 2),
            Err(MechanismError::DuplicateBadge)
        );
        assert_eq!(
            table.claim(4, 13, 21, 4, 2),
            Err(MechanismError::SlotOutOfRange)
        );
        assert_eq!(
            table.claim(2, 0, 21, 4, 2),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(
            table.claim(2, 13, 21, 64, 2),
            Err(MechanismError::InvalidBadge)
        );
        assert_eq!(
            table.claim(2, 13, 21, 4, 0),
            Err(MechanismError::InvalidIdentity)
        );
    }

    #[test]
    fn claim_or_get_is_idempotent_only_for_exact_identity() {
        let mut table = ProcessMechanismTable::<4>::new();
        let first = table.claim_or_get(1, 12, 20, 2, 1).unwrap();
        assert_eq!(table.claim_or_get(1, 12, 20, 2, 1), Ok(first));
        assert_eq!(
            table.claim_or_get(1, 12, 21, 2, 1),
            Err(MechanismError::SlotOccupied)
        );
        assert_eq!(
            table.claim_or_get(1, 13, 20, 2, 1),
            Err(MechanismError::SlotOccupied)
        );
        assert_eq!(
            table.claim_or_get(1, 12, 20, 3, 1),
            Err(MechanismError::SlotOccupied)
        );
        assert_eq!(
            table.claim_or_get(1, 12, 20, 2, 2),
            Err(MechanismError::SlotOccupied)
        );
    }

    #[test]
    fn release_frees_all_indexes() {
        let mut table = ProcessMechanismTable::<4>::new();
        let old = table.claim(1, 12, 20, 2, 1).unwrap();
        assert_eq!(table.live_len(), 1);
        assert_eq!(table.release_pi(1).unwrap().pid, 12);
        assert_eq!(table.live_len(), 0);
        assert_eq!(table.pi_for_pid(12), None);
        assert_eq!(table.pi_for_tid(20), None);
        assert_eq!(table.pi_for_badge(2), None);
        let replacement = table.claim(1, 14, 22, 2, 2).unwrap();
        assert_eq!(replacement.pid, 14);
        assert_eq!(table.release_exact(old), Err(MechanismError::StaleIdentity));
        assert_eq!(table.get(1), Some(replacement));
        assert_eq!(table.release_exact(replacement), Ok(replacement));
    }

    #[test]
    fn deletion_candidates_are_exact_generation_across_reused_slots() {
        let old = ProcessMechanism {
            pi: 1,
            pid: 12,
            main_tid: 20,
            top_badge: 2,
            generation: 7,
        };
        let candidate = ProcessDeletionCandidate::from_mechanism(old, true);
        let mut table = ProcessDeletionCandidateTable::<4>::new();
        assert_eq!(table.queue(candidate), Ok(true));
        assert_eq!(table.queue(candidate), Ok(false));
        assert_eq!(table.get(1), Some(candidate));
        assert!(candidate.matches_mechanism(old));

        let replacement = ProcessMechanism {
            pid: 13,
            main_tid: 21,
            generation: 8,
            ..old
        };
        assert!(!candidate.matches_mechanism(replacement));
        let replacement = ProcessDeletionCandidate::from_mechanism(replacement, true);
        assert_eq!(table.queue(replacement), Ok(true));
        assert_eq!(table.live_len(), 2);
        assert_eq!(table.get(1), None);
        assert_eq!(table.get_exact(1, candidate.pid, candidate.generation), Some(candidate));
        assert_eq!(table.get_exact(1, replacement.pid, replacement.generation), Some(replacement));
        assert_eq!(table.remove_exact(candidate), Ok(candidate));
        assert_eq!(table.live_len(), 1);
        assert_eq!(table.get(1), Some(replacement));
    }

    #[test]
    fn deletion_candidates_reject_stale_and_invalid_removal() {
        let mut table = ProcessDeletionCandidateTable::<2>::new();
        let candidate = ProcessDeletionCandidate {
            pi: 1,
            pid: 12,
            generation: 3,
            provider_objects: true,
            lpc_rundown_acknowledged: false,
            phase: ProcessDeletionPhase::AwaitingExecutionQuiescence,
            pending_primary_token: 0,
            pending_exception_port: 0,
            deleted_threads: 0,
        };
        table.queue(candidate).unwrap();
        assert_eq!(
            table.remove_exact(ProcessDeletionCandidate {
                generation: 4,
                ..candidate
            }),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(
            table.queue(ProcessDeletionCandidate { pi: 2, ..candidate }),
            Err(MechanismError::SlotOutOfRange)
        );
        assert_eq!(
            table.queue(ProcessDeletionCandidate {
                pid: 0,
                ..candidate
            }),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.get(1), Some(candidate));
    }

    #[test]
    fn deletion_candidate_phases_are_exact_and_monotonic() {
        let mechanism = ProcessMechanism {
            pi: 1,
            pid: 12,
            main_tid: 20,
            top_badge: 2,
            generation: 7,
        };
        let initial = ProcessDeletionCandidate::from_mechanism(mechanism, true);
        let mut table = ProcessDeletionCandidateTable::<3>::new();
        table.queue(initial).unwrap();

        let reclaiming = table.advance_exact(initial).unwrap();
        assert_eq!(reclaiming.phase, ProcessDeletionPhase::ReclaimingVm);
        assert_eq!(table.queue(initial), Ok(false));
        assert_eq!(table.get(1), Some(reclaiming));
        assert_eq!(
            table.advance_exact(initial),
            Err(MechanismError::StaleIdentity)
        );

        let retiring_execution = table.advance_exact(reclaiming).unwrap();
        let awaiting_references = table.record_execution_retirement_exact(retiring_execution).unwrap();
        let deleting = table.advance_exact(awaiting_references).unwrap();
        assert_eq!(
            table.advance_exact(deleting),
            Err(MechanismError::InvalidIdentity)
        );
        let finalizing = table
            .record_process_object_withdrawal_exact(deleting)
            .unwrap();
        assert_eq!(
            finalizing.phase,
            ProcessDeletionPhase::FinalizingProviderObjects
        );
        assert_eq!(finalizing.pending_primary_token, 0);
        assert_eq!(finalizing.pending_exception_port, 0);
        assert_eq!(finalizing.deleted_threads, 0);
        assert_eq!(
            table.advance_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table
            .record_process_object_deletion_exact(finalizing, 9, 17, 2)
            .unwrap();
        assert_eq!(
            table.advance_exact(releasing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table.release_primary_token_exact(releasing).unwrap();
        let releasing = table.release_exception_port_exact(releasing).unwrap();
        assert_eq!(releasing.deleted_threads, 2);
        let retiring = table.advance_exact(releasing).unwrap();
        assert_eq!(retiring.phase, ProcessDeletionPhase::Complete);
        assert_eq!(
            table.advance_exact(retiring),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.remove_exact(retiring), Ok(retiring));
    }

    fn queued_deletion_candidate(
        provider_objects: bool,
    ) -> (ProcessDeletionCandidateTable<2>, ProcessDeletionCandidate) {
        let candidate = ProcessDeletionCandidate::from_mechanism(
            ProcessMechanism {
                pi: 1,
                pid: 12,
                main_tid: 20,
                top_badge: 2,
                generation: 7,
            },
            provider_objects,
        );
        let mut table = ProcessDeletionCandidateTable::new();
        table.queue(candidate).unwrap();
        (table, candidate)
    }

    #[test]
    fn deletion_phase_order_keeps_references_through_provider_finalization() {
        use ProcessDeletionPhase::*;
        let phases = [
            AwaitingExecutionQuiescence,
            ReclaimingVm,
            RetiringExecution,
            AwaitingReferences,
            DeletingProcessObject,
            FinalizingProviderObjects,
            ReleasingExecutiveReferences,
            Complete,
        ];
        for pair in phases.windows(2) {
            assert_eq!(pair[0].next(), Some(pair[1]));
            assert!(pair[0] < pair[1]);
        }
        assert_eq!(Complete.next(), None);
    }

    #[test]
    fn deletion_queue_rejects_advanced_snapshots_without_resetting_work() {
        let (mut table, initial) = queued_deletion_candidate(true);
        let reclaiming = table.advance_exact(initial).unwrap();
        for phase in [
            ProcessDeletionPhase::ReclaimingVm,
            ProcessDeletionPhase::RetiringExecution,
            ProcessDeletionPhase::AwaitingReferences,
            ProcessDeletionPhase::DeletingProcessObject,
            ProcessDeletionPhase::FinalizingProviderObjects,
            ProcessDeletionPhase::ReleasingExecutiveReferences,
            ProcessDeletionPhase::Complete,
        ] {
            let advanced = ProcessDeletionCandidate { phase, ..initial };
            assert_eq!(table.queue(advanced), Err(MechanismError::InvalidIdentity));
            assert_eq!(table.get(initial.pi), Some(reclaiming));
            let mut empty = ProcessDeletionCandidateTable::<2>::new();
            assert_eq!(empty.queue(advanced), Err(MechanismError::InvalidIdentity));
            assert_eq!(empty.live_len(), 0);
        }
        assert_eq!(table.queue(initial), Ok(false));
        assert_eq!(table.get(initial.pi), Some(reclaiming));
    }

    #[test]
    fn withdrawal_and_deletion_cannot_skip_preceding_work() {
        let (mut table, initial) = queued_deletion_candidate(true);
        let mut current = initial;
        for _ in 0..4 {
            assert_eq!(
                table.record_process_object_withdrawal_exact(current),
                Err(MechanismError::InvalidIdentity)
            );
            assert_eq!(
                table.record_process_object_deletion_exact(current, 9, 17, 2),
                Err(MechanismError::InvalidIdentity)
            );
            assert_eq!(table.get(current.pi), Some(current));
            current = if current.phase == ProcessDeletionPhase::RetiringExecution {
                assert_eq!(
                    table.advance_exact(current),
                    Err(MechanismError::InvalidIdentity)
                );
                table.record_execution_retirement_exact(current).unwrap()
            } else {
                table.advance_exact(current).unwrap()
            };
        }
        assert_eq!(current.phase, ProcessDeletionPhase::DeletingProcessObject);
        assert_eq!(
            table.record_process_object_deletion_exact(current, 9, 17, 2),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.get(current.pi), Some(current));
        let finalizing = table
            .record_process_object_withdrawal_exact(current)
            .unwrap();
        assert_eq!(
            table.record_process_object_withdrawal_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(
            table.release_primary_token_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(
            table.release_exception_port_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.get(finalizing.pi), Some(finalizing));
    }

    #[test]
    fn exact_withdrawal_rejects_stale_or_modified_snapshots_without_effects() {
        let (mut table, initial) = queued_deletion_candidate(true);
        let reclaiming = table.advance_exact(initial).unwrap();
        let retiring_execution = table.advance_exact(reclaiming).unwrap();
        let awaiting_references = table.record_execution_retirement_exact(retiring_execution).unwrap();
        let deleting = table.advance_exact(awaiting_references).unwrap();
        for stale in [
            initial,
            reclaiming,
            ProcessDeletionCandidate {
                generation: 8,
                ..deleting
            },
            ProcessDeletionCandidate {
                pid: 13,
                ..deleting
            },
            ProcessDeletionCandidate {
                provider_objects: false,
                ..deleting
            },
            ProcessDeletionCandidate {
                pending_primary_token: 9,
                ..deleting
            },
        ] {
            assert_eq!(
                table.record_process_object_withdrawal_exact(stale),
                Err(MechanismError::StaleIdentity)
            );
            assert_eq!(table.get(deleting.pi), Some(deleting));
        }
        assert_eq!(
            table.record_process_object_withdrawal_exact(ProcessDeletionCandidate {
                pi: 2,
                ..deleting
            }),
            Err(MechanismError::SlotOutOfRange)
        );
        let finalizing = table
            .record_process_object_withdrawal_exact(deleting)
            .unwrap();
        assert_eq!(
            table.record_process_object_withdrawal_exact(deleting),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(table.get(finalizing.pi), Some(finalizing));
    }

    #[test]
    fn finalized_deletion_publishes_reference_payload_only_once() {
        let (mut table, initial) = queued_deletion_candidate(true);
        let reclaiming = table.advance_exact(initial).unwrap();
        let retiring_execution = table.advance_exact(reclaiming).unwrap();
        let awaiting_references = table.record_execution_retirement_exact(retiring_execution).unwrap();
        let deleting = table.advance_exact(awaiting_references).unwrap();
        let finalizing = table
            .record_process_object_withdrawal_exact(deleting)
            .unwrap();
        assert_eq!(
            table.advance_exact(ProcessDeletionCandidate {
                phase: ProcessDeletionPhase::ReleasingExecutiveReferences,
                ..finalizing
            }),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(
            table.record_process_object_deletion_exact(deleting, 5, 6, 7),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(
            table.record_process_object_deletion_exact(
                ProcessDeletionCandidate {
                    pi: 2,
                    ..finalizing
                },
                5,
                6,
                7
            ),
            Err(MechanismError::SlotOutOfRange)
        );
        let releasing = table
            .record_process_object_deletion_exact(finalizing, 9, 17, 2)
            .unwrap();
        assert_eq!(
            table.record_process_object_deletion_exact(finalizing, 5, 6, 7),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(
            table.record_process_object_deletion_exact(releasing, 5, 6, 7),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(
            table.record_process_object_withdrawal_exact(releasing),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.get(releasing.pi), Some(releasing));
        let without_port = table.release_exception_port_exact(releasing).unwrap();
        assert_eq!(
            table.advance_exact(without_port),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(
            table.release_primary_token_exact(releasing),
            Err(MechanismError::StaleIdentity)
        );
        let released = table.release_primary_token_exact(without_port).unwrap();
        assert_eq!(
            table.advance_exact(released).unwrap().phase,
            ProcessDeletionPhase::Complete
        );
    }

    #[test]
    fn no_provider_objects_still_requires_exact_withdrawal_and_final_retirement() {
        let (mut table, initial) = queued_deletion_candidate(false);
        let reclaiming = table.advance_exact(initial).unwrap();
        let retiring_execution = table.advance_exact(reclaiming).unwrap();
        let awaiting_references = table.record_execution_retirement_exact(retiring_execution).unwrap();
        let deleting = table.advance_exact(awaiting_references).unwrap();
        assert_eq!(
            table.advance_exact(deleting),
            Err(MechanismError::InvalidIdentity)
        );
        let finalizing = table
            .record_process_object_withdrawal_exact(deleting)
            .unwrap();
        assert_eq!(
            table.advance_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table
            .record_process_object_deletion_exact(finalizing, 0, 0, 0)
            .unwrap();
        let retiring = table.advance_exact(releasing).unwrap();
        assert!(!retiring.provider_objects);
        table.remove_exact(retiring).unwrap();
        assert_eq!(
            table.record_process_object_withdrawal_exact(deleting),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(
            table.record_process_object_deletion_exact(finalizing, 9, 17, 2),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(table.live_len(), 0);
    }

    #[test]
    fn deletion_removal_retains_every_started_phase() {
        let (mut table, initial) = queued_deletion_candidate(true);
        let reclaiming = table.advance_exact(initial).unwrap();
        assert_eq!(
            table.remove_exact(reclaiming),
            Err(MechanismError::InvalidIdentity)
        );
        assert_eq!(table.get(initial.pi), Some(reclaiming));
        let retiring_execution = table.advance_exact(reclaiming).unwrap();
        let awaiting_references = table.record_execution_retirement_exact(retiring_execution).unwrap();
        let deleting = table.advance_exact(awaiting_references).unwrap();
        assert_eq!(
            table.remove_exact(deleting),
            Err(MechanismError::InvalidIdentity)
        );
        let finalizing = table
            .record_process_object_withdrawal_exact(deleting)
            .unwrap();
        assert_eq!(
            table.remove_exact(finalizing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table
            .record_process_object_deletion_exact(finalizing, 9, 17, 2)
            .unwrap();
        assert_eq!(
            table.remove_exact(releasing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table.release_primary_token_exact(releasing).unwrap();
        assert_eq!(
            table.remove_exact(releasing),
            Err(MechanismError::InvalidIdentity)
        );
        let releasing = table.release_exception_port_exact(releasing).unwrap();
        assert_eq!(
            table.remove_exact(releasing),
            Err(MechanismError::InvalidIdentity)
        );
        let retiring = table.advance_exact(releasing).unwrap();
        assert_eq!(
            table.remove_exact(releasing),
            Err(MechanismError::StaleIdentity)
        );
        assert_eq!(table.get(initial.pi), Some(retiring));
        assert_eq!(table.remove_exact(retiring), Ok(retiring));
    }

    #[test]
    fn deletion_removal_rejects_pending_payload_in_otherwise_removable_phases() {
        let (_, initial) = queued_deletion_candidate(false);
        for candidate in [
            ProcessDeletionCandidate {
                pending_primary_token: 9,
                ..initial
            },
            ProcessDeletionCandidate {
                pending_exception_port: 17,
                ..initial
            },
            ProcessDeletionCandidate {
                deleted_threads: 2,
                ..initial
            },
            ProcessDeletionCandidate {
                phase: ProcessDeletionPhase::Complete,
                pending_primary_token: 9,
                ..initial
            },
            ProcessDeletionCandidate {
                phase: ProcessDeletionPhase::Complete,
                pending_exception_port: 17,
                ..initial
            },
        ] {
            let mut table = ProcessDeletionCandidateTable::<2>::new();
            assert_eq!(table.queue(candidate), Err(MechanismError::InvalidIdentity));
            assert_eq!(table.live_len(), 0);
            table.records.push(candidate);
            assert_eq!(
                table.remove_exact(candidate),
                Err(MechanismError::InvalidIdentity)
            );
            assert_eq!(table.get(candidate.pi), Some(candidate));
        }
    }

    #[test]
    fn deletion_clear_refuses_all_live_phases_atomically() {
        let (_, initial) = queued_deletion_candidate(true);
        for phase in [
            ProcessDeletionPhase::AwaitingExecutionQuiescence,
            ProcessDeletionPhase::ReclaimingVm,
            ProcessDeletionPhase::RetiringExecution,
            ProcessDeletionPhase::AwaitingReferences,
            ProcessDeletionPhase::DeletingProcessObject,
            ProcessDeletionPhase::FinalizingProviderObjects,
            ProcessDeletionPhase::ReleasingExecutiveReferences,
            ProcessDeletionPhase::Complete,
        ] {
            let mut table = ProcessDeletionCandidateTable::<2>::new();
            assert_eq!(table.clear(), Ok(()));
            let candidate = ProcessDeletionCandidate { phase, ..initial };
            if phase == ProcessDeletionPhase::AwaitingExecutionQuiescence {
                table.queue(candidate).unwrap();
            } else {
                assert_eq!(table.queue(candidate), Err(MechanismError::InvalidIdentity));
                assert_eq!(table.live_len(), 0);
                table.records.push(candidate);
            }
            let before = table.clone();
            assert_eq!(table.clear(), Err(MechanismError::SlotOccupied));
            assert_eq!(table, before);
        }
        let (mut table, initial) = queued_deletion_candidate(false);
        table.remove_exact(initial).unwrap();
        assert_eq!(table.clear(), Ok(()));
        assert_eq!(table.live_len(), 0);
    }

    #[test]
    fn thread_claim_indexes_main_and_pool_slots() {
        let mut table = ThreadMechanismTable::<3, 2>::new();
        assert_eq!(
            table.claim_main(1, 10).unwrap(),
            ThreadMechanism {
                pi: 1,
                tid: 10,
                kind: ThreadMechanismKind::Main
            }
        );
        assert_eq!(
            table.claim_pool(1, 0, 11).unwrap(),
            ThreadMechanism {
                pi: 1,
                tid: 11,
                kind: ThreadMechanismKind::Pool { slot: 0 }
            }
        );
        assert_eq!(table.main_tid_for_pi(1), Some(10));
        assert_eq!(table.pool_tid_for_slot(1, 0), Some(11));
        assert_eq!(table.pi_for_tid(10), Some(1));
        assert_eq!(table.pool_slot_for_tid(11), Some((1, 0)));
        assert_eq!(table.pool_slot_for_tid(10), None);
        assert_eq!(table.live_len(), 2);
    }

    #[test]
    fn thread_claim_rejects_collisions() {
        let mut table = ThreadMechanismTable::<3, 2>::new();
        table.claim_main(1, 10).unwrap();
        table.claim_pool(1, 0, 11).unwrap();
        assert_eq!(table.claim_main(1, 12), Err(MechanismError::SlotOccupied));
        assert_eq!(table.claim_main(2, 10), Err(MechanismError::DuplicateTid));
        assert_eq!(
            table.claim_pool(1, 0, 12),
            Err(MechanismError::SlotOccupied)
        );
        assert_eq!(
            table.claim_pool(1, 1, 11),
            Err(MechanismError::DuplicateTid)
        );
        assert_eq!(
            table.claim_pool(3, 0, 12),
            Err(MechanismError::SlotOutOfRange)
        );
        assert_eq!(
            table.claim_pool(1, 2, 12),
            Err(MechanismError::SlotOutOfRange)
        );
        assert_eq!(
            table.claim_pool(1, 1, 0),
            Err(MechanismError::InvalidIdentity)
        );
    }

    #[test]
    fn thread_release_by_tid_frees_slot() {
        let mut table = ThreadMechanismTable::<3, 2>::new();
        table.claim_main(1, 10).unwrap();
        table.claim_pool(1, 0, 11).unwrap();
        assert_eq!(table.release_tid(11).unwrap().tid, 11);
        assert_eq!(table.pool_tid_for_slot(1, 0), None);
        assert_eq!(table.claim_pool(1, 0, 12).unwrap().tid, 12);
        assert_eq!(table.release_main(1).unwrap().tid, 10);
        assert_eq!(table.main_tid_for_pi(1), None);
        assert_eq!(table.claim_main(1, 13).unwrap().tid, 13);
    }
}
