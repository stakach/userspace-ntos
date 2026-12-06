//! Bounded, nonblocking diagnostic state shared by the root and isolated USER provider.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorProbeKey {
    pub pi: u64,
    pub pid: u64,
    pub generation: u64,
    pub tid: u64,
    pub hwnd: u64,
    pub queue: u64,
    /// Both HWND generation and queue allocation were validated while pinned.
    pub exact: bool,
}

impl CursorProbeKey {
    pub const fn is_valid(self) -> bool {
        self.pi != 0
            && self.pid != 0
            && self.generation != 0
            && self.tid != 0
            && (!self.exact || (self.hwnd != 0 && self.queue != 0))
    }

    pub const fn same_exact_owner(self, other: Self) -> bool {
        self.exact
            && other.exact
            && self.pi == other.pi
            && self.pid == other.pid
            && self.generation == other.generation
            && self.tid == other.tid
            && self.hwnd == other.hwnd
            && self.queue == other.queue
    }
}

/// USER accepts zero/FFFF generations as legacy handles; all other requests must match the
/// pinned entry's current generation. The caller still checks entry type and exact queue owner.
pub const fn cursor_probe_handle_generation_matches(requested: u64, canonical: u64) -> bool {
    if requested > u32::MAX as u64
        || canonical > u32::MAX as u64
        || requested & 0xffff != canonical & 0xffff
    {
        return false;
    }
    let generation = (requested >> 16) & 0xffff;
    generation == 0 || generation == 0xffff || generation == ((canonical >> 16) & 0xffff)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum CursorProbeStage {
    HandlerGetMove,
    HandlerPeekMove,
    CopiedGetMove,
    CopiedPeekMove,
    CallbackIntent,
    CallbackReturned,
    ProviderResumed,
    SetEntered,
    SetReturned,
    PumpIngress,
    PumpHandler,
    PumpDirect,
    PumpRetained,
    DispatchInputMove,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PumpMessageReceipt {
    pub output_len: u32,
    /// `Some(0)` is a published message ID; `None` means no MSG was published.
    pub message: Option<u32>,
    /// True only after the complete MSG reached the client output buffer.
    pub copied: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorProbeEvent {
    pub key: CursorProbeKey,
    pub stage: CursorProbeStage,
    pub dispatch: u64,
    pub callback: u64,
    /// Value read from the pinned queue; zero means unknown for partial events.
    pub cursor: u64,
    pub value: u64,
    pub auxiliary: u64,
    /// Present only for a Get/Peek stage. Retained in the census after raw print sampling.
    pub pump: Option<PumpMessageReceipt>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorProbeRow {
    pub event: CursorProbeEvent,
    pub sequence: u64,
    pub observations: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CursorProbeSnapshot<const N: usize> {
    pub rows: [Option<CursorProbeRow>; N],
    pub total: u64,
    pub collisions: u64,
    pub evictions: u64,
    pub invalid: u64,
    pub partial: u64,
}

impl<const N: usize> CursorProbeSnapshot<N> {
    pub const fn coverage_lost(&self) -> bool {
        self.collisions != 0 || self.evictions != 0 || self.invalid != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorRecord {
    Inserted,
    Updated,
    Evicted,
    Collision,
    Invalid,
}

/// The lock is never waited on: a nested callback or concurrent root snapshot can lose an
/// observation, and the counters make that loss explicit. No print or IPC occurs under it.
pub struct CursorProbeLedger<const N: usize> {
    busy: AtomicBool,
    rows: UnsafeCell<[Option<CursorProbeRow>; N]>,
    total: AtomicU64,
    collisions: AtomicU64,
    evictions: AtomicU64,
    invalid: AtomicU64,
    partial: AtomicU64,
}

// Every access to rows is guarded by the successful Acquire/Release CAS on busy.
unsafe impl<const N: usize> Sync for CursorProbeLedger<N> {}

impl<const N: usize> CursorProbeLedger<N> {
    pub const fn new() -> Self {
        Self {
            busy: AtomicBool::new(false),
            rows: UnsafeCell::new([None; N]),
            total: AtomicU64::new(0),
            collisions: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
            invalid: AtomicU64::new(0),
            partial: AtomicU64::new(0),
        }
    }

    pub fn try_record(&self, event: CursorProbeEvent) -> CursorRecord {
        if !event.key.is_valid() || N == 0 {
            self.invalid.fetch_add(1, Ordering::Relaxed);
            return CursorRecord::Invalid;
        }
        if self
            .busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            self.collisions.fetch_add(1, Ordering::Relaxed);
            return CursorRecord::Collision;
        }
        let sequence = self.total.fetch_add(1, Ordering::Relaxed) + 1;
        if !event.key.exact {
            self.partial.fetch_add(1, Ordering::Relaxed);
        }
        let rows = unsafe { &mut *self.rows.get() };
        let existing = rows.iter().position(|row| {
            row.is_some_and(|row| row.event.key == event.key && row.event.stage == event.stage)
        });
        let vacant = rows.iter().position(Option::is_none);
        let index = existing.or(vacant).unwrap_or_else(|| {
            rows.iter()
                .enumerate()
                .min_by_key(|(_, row)| row.unwrap().sequence)
                .unwrap()
                .0
        });
        let outcome = if existing.is_some() {
            CursorRecord::Updated
        } else if vacant.is_some() {
            CursorRecord::Inserted
        } else {
            self.evictions.fetch_add(1, Ordering::Relaxed);
            CursorRecord::Evicted
        };
        let observations = if existing.is_some() {
            rows[index].unwrap().observations + 1
        } else {
            1
        };
        rows[index] = Some(CursorProbeRow {
            event,
            sequence,
            observations,
        });
        self.busy.store(false, Ordering::Release);
        outcome
    }

    pub fn snapshot(&self) -> Option<CursorProbeSnapshot<N>> {
        self.busy
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .ok()?;
        let before = (
            self.collisions.load(Ordering::Acquire),
            self.invalid.load(Ordering::Acquire),
        );
        let snapshot = CursorProbeSnapshot {
            rows: unsafe { *self.rows.get() },
            total: self.total.load(Ordering::Relaxed),
            collisions: self.collisions.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            invalid: self.invalid.load(Ordering::Relaxed),
            partial: self.partial.load(Ordering::Relaxed),
        };
        let after = (
            self.collisions.load(Ordering::Acquire),
            self.invalid.load(Ordering::Acquire),
        );
        self.busy.store(false, Ordering::Release);
        (before == after).then_some(snapshot)
    }

    #[cfg(test)]
    pub(crate) fn force_busy_for_test(&self) {
        self.busy.store(true, Ordering::Release);
    }
    #[cfg(test)]
    pub(crate) fn clear_busy_for_test(&self) {
        self.busy.store(false, Ordering::Release);
    }
}
