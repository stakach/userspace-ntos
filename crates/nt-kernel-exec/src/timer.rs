//! Timer objects + a deterministic clock (spec §6.4, §10). A `KTIMER` is opaque
//! driver storage; the runtime keeps its metadata keyed by the driver's pointer.
//! A due timer sets its signaled state and queues its associated DPC. All units
//! at the API boundary are Windows 100ns intervals.

use crate::hosted_dpc::HostedDpcResourceIdentity;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use nt_time::{AdjustableClock, Deadline, TimeSnapshot};

/// Input frequency of the PC-compatible 8254 timer.
pub const PIT_INPUT_HZ: u64 = 1_193_182;
const HUNDRED_NS_PER_SECOND: u64 = 10_000_000;
const PIT_MAX_TICKS: u64 = 65_536;
/// A delay that needs every tick of one shot. A longer one needs no more.
const PIT_LONGEST_DELAY_100NS: u64 = PIT_MAX_TICKS * HUNDRED_NS_PER_SECOND / PIT_INPUT_HZ + 1;

/// A timer owner being available is not proof that a newly published deadline was programmed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerRearmOutcome {
    Unavailable,
    Idle,
    Programmed,
    Failed,
}

impl TimerRearmOutcome {
    pub const fn owner_available(self) -> bool {
        matches!(self, Self::Idle | Self::Programmed)
    }

    pub const fn deadline_programmed(self) -> bool {
        matches!(self, Self::Programmed)
    }
}

/// Retained demand for a physical timer shot. A nested publisher can add work
/// while an earlier programming attempt is in flight; only that attempt's
/// captured publication may be acknowledged.
pub struct TimerRearmDemand {
    publication: AtomicU64,
    acknowledged: AtomicU64,
}

#[must_use = "finish the captured rearm attempt after timer programming"]
pub struct TimerRearmAttempt<'a> {
    demand: &'a TimerRearmDemand,
    publication: u64,
    claimable: bool,
}

impl TimerRearmDemand {
    pub const fn new() -> Self {
        Self { publication: AtomicU64::new(0), acknowledged: AtomicU64::new(0) }
    }

    pub fn publish(&self) {
        self.publication.fetch_add(1, Ordering::Release);
    }

    pub fn is_pending(&self) -> bool {
        self.publication.load(Ordering::Acquire) != self.acknowledged.load(Ordering::Acquire)
    }

    /// An unavailable queue borrow cannot justify either programming or idle.
    pub fn begin(&self, claimable: Option<bool>) -> Option<TimerRearmAttempt<'_>> {
        let claimable = claimable?;
        let publication = self.publication.load(Ordering::Acquire);
        (publication != self.acknowledged.load(Ordering::Acquire)).then_some(TimerRearmAttempt {
            demand: self, publication, claimable,
        })
    }
}

impl Default for TimerRearmDemand {
    fn default() -> Self { Self::new() }
}

impl TimerRearmAttempt<'_> {
    /// A successful shot covers the sampled work. Idle is conclusive only when
    /// the sampled queue had no claimable sector. Failure retains the demand.
    pub fn finish(self, outcome: TimerRearmOutcome) -> bool {
        if matches!(outcome, TimerRearmOutcome::Programmed)
            || (!self.claimable && matches!(outcome, TimerRearmOutcome::Idle))
        {
            self.demand.acknowledged.fetch_max(self.publication, Ordering::AcqRel);
            return true;
        }
        false
    }
}

/// Outer receive preconditions, sampled from the current timer and scheduler owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerReceiveState {
    pub registered: bool,
    pub active: bool,
    pub delivery_running: bool,
    pub continuation_running: bool,
    pub pending_delivery: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TimerReceiveError {
    UnregisteredOwner,
    UnavailableOwner,
    ActiveDelivery,
    ActiveContinuation,
    PendingDelivery,
    Rearm(TimerRearmOutcome),
}

impl TimerReceiveState {
    /// Refuse blocking ingress before effects if ownership is unavailable or still executing.
    /// `None` means memory-only reconciliation needed no new shot, not an unavailable owner.
    /// The callback must report every programming attempt and must not replace the sampled owner.
    /// Neither success nor failure acknowledges retained scheduling demand.
    pub fn prepare(
        self,
        rearm: impl FnOnce() -> Option<TimerRearmOutcome>,
    ) -> Result<(), TimerReceiveError> {
        if !self.registered {
            return Err(TimerReceiveError::UnregisteredOwner);
        }
        if !self.active {
            return Err(TimerReceiveError::UnavailableOwner);
        }
        if self.delivery_running {
            return Err(TimerReceiveError::ActiveDelivery);
        }
        if self.continuation_running {
            return Err(TimerReceiveError::ActiveContinuation);
        }
        if self.pending_delivery {
            return Err(TimerReceiveError::PendingDelivery);
        }
        match rearm() {
            Some(outcome) if !outcome.owner_available() => Err(TimerReceiveError::Rearm(outcome)),
            _ => Ok(()),
        }
    }
}

/// One bounded channel-0 one-shot. A zero reload is the 8254 encoding of 65,536 ticks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PitOneShot {
    pub reload: u16,
    pub ticks: u32,
    pub wake_deadline_100ns: u64,
    pub chunked: bool,
}

impl PitOneShot {
    /// Program channel 0 in mode 0, low byte then high byte. Failure leaves the hardware
    /// state uncertain; the caller must disable the source rather than publish an armed shot.
    pub fn program<E>(&self, mut write: impl FnMut(u16, u8) -> Result<(), E>) -> Result<(), E> {
        write(0x43, 0x30)?;
        write(0x40, self.reload as u8)?;
        write(0x40, (self.reload >> 8) as u8)
    }
}

/// Convert an NT monotonic deadline into one PC timer channel-0 one-shot.
///
/// The PIT cannot represent more than 65,536 input clocks. Longer waits are deliberately split into
/// bounded chunks; the interrupt owner re-evaluates the authoritative wait queue after every chunk.
/// Both conversions round upward so neither timer granularity nor integer truncation can wake a
/// waiter before its requested deadline.
pub fn pit_oneshot_for_deadline(
    now_100ns: u64,
    deadline_100ns: u64,
    minimum_delay_100ns: u64,
) -> PitOneShot {
    let requested = deadline_100ns
        .saturating_sub(now_100ns)
        .max(minimum_delay_100ns)
        .clamp(1, PIT_LONGEST_DELAY_100NS);
    let ticks = (requested * PIT_INPUT_HZ).div_ceil(HUNDRED_NS_PER_SECOND).min(PIT_MAX_TICKS);
    let represented_100ns = (ticks * HUNDRED_NS_PER_SECOND).div_ceil(PIT_INPUT_HZ);
    let wake_deadline_100ns = now_100ns.saturating_add(represented_100ns);
    PitOneShot {
        reload: if ticks == PIT_MAX_TICKS {
            0
        } else {
            ticks as u16
        },
        ticks: ticks as u32,
        wake_deadline_100ns,
        chunked: wake_deadline_100ns < deadline_100ns,
    }
}

/// A live one-shot is sufficient when its physical wake is no later than the next
/// selected deadline. An expired or delivered shot cannot cover new demand, even
/// if its former wake time compares favourably with that deadline.
pub const fn pit_oneshot_covers_deadline(
    armed: bool,
    physical_wake_100ns: u64,
    now_100ns: u64,
    selected_deadline_100ns: u64,
) -> bool {
    armed && now_100ns < physical_wake_100ns
        && physical_wake_100ns <= selected_deadline_100ns
}

/// Authority to reuse one physical PIT shot. A timer notification or an idle
/// selection retires it before any subsequent rearm decision. The wake target
/// remains available for diagnostics after retirement.
pub struct PitOneShotAuthority {
    physical_wake_100ns: AtomicU64,
    armed: AtomicBool,
}

impl PitOneShotAuthority {
    pub const fn new() -> Self {
        Self { physical_wake_100ns: AtomicU64::new(0), armed: AtomicBool::new(false) }
    }

    pub fn publish(&self, physical_wake_100ns: u64) {
        self.physical_wake_100ns.store(physical_wake_100ns, Ordering::Relaxed);
        self.armed.store(true, Ordering::Release);
    }

    pub fn invalidate(&self) {
        self.armed.store(false, Ordering::Release);
    }

    pub fn covers(&self, now_100ns: u64, selected_deadline_100ns: u64) -> bool {
        pit_oneshot_covers_deadline(
            self.armed.load(Ordering::Acquire),
            self.physical_wake_100ns.load(Ordering::Relaxed),
            now_100ns,
            selected_deadline_100ns,
        )
    }

    /// The shot to program for `deadline_100ns`, or `None` when the live shot is retained.
    ///
    /// A fresh shot rounds its wake up past the deadline (PIT ticks and the minimum arm), so
    /// comparing the live wake with the deadline alone reprogrammed an unchanged deadline on
    /// every rearm. The live shot is kept whenever it wakes no later than a fresh one would.
    pub fn select(&self, now_100ns: u64, deadline_100ns: u64, minimum_delay_100ns: u64)
        -> Option<PitOneShot> {
        let fresh = pit_oneshot_for_deadline(now_100ns, deadline_100ns, minimum_delay_100ns);
        let feasible = deadline_100ns.max(fresh.wake_deadline_100ns);
        (!self.covers(now_100ns, feasible)).then_some(fresh)
    }

    pub fn is_armed(&self) -> bool {
        self.armed.load(Ordering::Acquire)
    }

    pub fn physical_wake_100ns(&self) -> u64 {
        self.physical_wake_100ns.load(Ordering::Relaxed)
    }
}

impl Default for PitOneShotAuthority {
    fn default() -> Self { Self::new() }
}

/// A monotonic + system time source (spec §10). Host tests use [`FakeClock`].
pub trait Clock {
    fn snapshot(&self) -> TimeSnapshot;
}

/// Expand Win32 generic access bits into the timer object's native access mask.
pub fn map_timer_access(mut access: u32) -> u32 {
    const TIMER_QUERY_STATE: u32 = 0x0001;
    const TIMER_MODIFY_STATE: u32 = 0x0002;
    const SYNCHRONIZE: u32 = 0x0010_0000;
    const TIMER_ALL_ACCESS: u32 = 0x001F_0003;

    if access & 0x8000_0000 != 0 {
        access |= 0x0002_0000 | TIMER_QUERY_STATE;
    }
    if access & 0x4000_0000 != 0 {
        access |= 0x0002_0000 | TIMER_MODIFY_STATE;
    }
    if access & 0x2000_0000 != 0 {
        access |= 0x0002_0000 | SYNCHRONIZE;
    }
    if access & (0x1000_0000 | 0x0200_0000) != 0 {
        access |= TIMER_ALL_ACCESS;
    }
    access & !(0xF000_0000 | 0x0200_0000)
}

/// A deterministic fake clock for tests (spec §10.3).
#[derive(Debug)]
pub struct FakeClock {
    mono: u64,
    system: AdjustableClock,
}

impl FakeClock {
    pub fn new() -> Self {
        Self {
            mono: 0,
            system: AdjustableClock::new(0, 0),
        }
    }
    /// Advance monotonic + system time by `d` 100ns units.
    pub fn advance_100ns(&mut self, d: u64) {
        self.mono = self.mono.saturating_add(d);
    }
    /// Advance by `ms` milliseconds.
    pub fn advance_ms(&mut self, ms: u64) {
        self.advance_100ns(ms * 10_000);
    }
    pub fn set_system_time(&mut self, t: u64) {
        self.system.set_system_time(self.mono, t).unwrap();
    }
}

impl Clock for FakeClock {
    fn snapshot(&self) -> TimeSnapshot {
        self.system.snapshot(self.mono)
    }
}

impl Default for FakeClock {
    fn default() -> Self {
        Self::new()
    }
}

struct Timer {
    ptr: u64,
    deadline: Deadline,
    period_100ns: u64,
    dpc_ptr: Option<u64>,
    dpc_resource: Option<HostedDpcResourceIdentity>,
    active: bool,
    signaled: bool,
    generation: u64,
}

/// A timer that became signaled during a queue drain.
///
/// The runtime needs the timer identity even when no DPC is attached so it can
/// publish the dispatcher-header signal state and wake object waiters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerExpiry {
    pub timer_ptr: u64,
    /// The exact set generation that expired, retained across periodic rescheduling.
    pub generation: u64,
    pub dpc_ptr: Option<u64>,
    /// The device that the driver served when it set the timer.
    pub dpc_resource: Option<HostedDpcResourceIdentity>,
}

/// Copied owner of the earliest active timer at one clock snapshot.
/// Observation does not expire or otherwise change the timer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveTimerSnapshot {
    pub timer_ptr: u64,
    pub generation: u64,
    pub deadline: Deadline,
    pub projected_monotonic_100ns: u64,
    pub period_100ns: u64,
    pub dpc_ptr: Option<u64>,
}

/// The Driver Host's timer queue (spec §6.4).
#[derive(Default)]
pub struct TimerQueue {
    timers: Vec<Timer>,
    next_gen: u64,
}

impl TimerQueue {
    pub fn new() -> Self {
        Self {
            timers: Vec::new(),
            next_gen: 0,
        }
    }

    fn slot(&mut self, ptr: u64) -> &mut Timer {
        if let Some(i) = self.timers.iter().position(|t| t.ptr == ptr) {
            return &mut self.timers[i];
        }
        self.timers.push(Timer {
            ptr,
            deadline: Deadline::Infinite,
            period_100ns: 0,
            dpc_ptr: None,
            dpc_resource: None,
            active: false,
            signaled: false,
            generation: 0,
        });
        self.timers.last_mut().unwrap()
    }

    /// `KeInitializeTimer` / `KeInitializeTimerEx`.
    pub fn initialize(&mut self, ptr: u64) {
        let t = self.slot(ptr);
        t.active = false;
        t.signaled = false;
        t.dpc_ptr = None;
        t.dpc_resource = None;
        t.period_100ns = 0;
    }

    /// `KeSetTimer` / `KeSetTimerEx`. `due_time` is a 100ns `LARGE_INTEGER`:
    /// negative = relative to now, non-negative = absolute system time.
    /// `period_ms` = 0 for one-shot. Associates `dpc_ptr` if given. Returns whether
    /// the timer was already active (like `KeSetTimer`). Resetting bumps the
    /// generation, invalidating any prior due time (spec §6.4).
    pub fn set(
        &mut self,
        ptr: u64,
        due_time: i64,
        period_ms: u32,
        dpc_ptr: Option<u64>,
        clock: &dyn Clock,
    ) -> bool {
        self.set_for_device(ptr, due_time, period_ms, dpc_ptr, None, clock)
    }

    /// [`Self::set`] for a timer whose DPC works with a device of its driver.
    pub fn set_for_device(
        &mut self,
        ptr: u64,
        due_time: i64,
        period_ms: u32,
        dpc_ptr: Option<u64>,
        dpc_resource: Option<HostedDpcResourceIdentity>,
        clock: &dyn Clock,
    ) -> bool {
        let now = clock.snapshot();
        let deadline = Deadline::from_nt_timeout(Some(due_time), now);
        let gen = self.next_gen;
        self.next_gen += 1;
        let was_active = self.slot(ptr).active;
        let t = self.slot(ptr);
        t.deadline = deadline;
        t.period_100ns = period_ms as u64 * 10_000;
        t.dpc_ptr = dpc_ptr;
        t.dpc_resource = dpc_resource;
        t.active = true;
        t.signaled = false;
        t.generation = gen;
        was_active
    }

    /// `KeCancelTimer` — returns whether the timer was active.
    pub fn cancel(&mut self, ptr: u64) -> bool {
        match self.timers.iter_mut().find(|t| t.ptr == ptr) {
            Some(t) if t.active => {
                t.active = false;
                true
            }
            _ => false,
        }
    }

    /// `KeReadStateTimer` — the signaled state.
    pub fn read_state(&self, ptr: u64) -> bool {
        self.timers.iter().any(|t| t.ptr == ptr && t.signaled)
    }

    pub fn is_active(&self, ptr: u64) -> bool {
        self.timers.iter().any(|t| t.ptr == ptr && t.active)
    }

    pub fn active_count(&self) -> usize {
        self.timers.iter().filter(|t| t.active).count()
    }

    pub fn capacity(&self) -> usize {
        self.timers.capacity()
    }

    /// Earliest active comparator target at the clock's current snapshot.
    pub fn next_deadline(&self, clock: &dyn Clock) -> Option<u64> {
        self.next_deadline_at(clock.snapshot())
    }

    pub fn next_deadline_at(&self, now: TimeSnapshot) -> Option<u64> {
        self.earliest_active_at(now)
            .map(|timer| timer.projected_monotonic_100ns)
    }

    /// Break equal comparator targets by timer identity, then generation, so
    /// diagnostic selection is independent of the queue's insertion order.
    pub fn earliest_active_at(&self, now: TimeSnapshot) -> Option<ActiveTimerSnapshot> {
        self.timers
            .iter()
            .filter(|timer| timer.active)
            .filter_map(|timer| Some(ActiveTimerSnapshot {
                timer_ptr: timer.ptr,
                generation: timer.generation,
                deadline: timer.deadline,
                projected_monotonic_100ns: timer.deadline.monotonic_target(now)?,
                period_100ns: timer.period_100ns,
                dpc_ptr: timer.dpc_ptr,
            }))
            .min_by_key(|timer| (timer.projected_monotonic_100ns,
                timer.timer_ptr, timer.generation))
    }

    /// Discard all timers while keeping the generation sequence. A later timer at
    /// the same pointer cannot acquire an identity held by an old expiry receipt.
    pub fn clear(&mut self) {
        self.timers.clear();
    }

    /// The timer's current generation (bumped on every `set`; a stale expiry
    /// captured against an older generation must be ignored, spec §6.4).
    pub fn generation(&self, ptr: u64) -> Option<u64> {
        self.timers
            .iter()
            .find(|t| t.ptr == ptr)
            .map(|t| t.generation)
    }

    /// Expire all due timers: set their signaled state, reschedule periodic
    /// ones, and return both the timer and optional `KDPC` identities.
    pub fn run_due_expirations(&mut self, clock: &dyn Clock) -> Vec<TimerExpiry> {
        self.run_due_expirations_at(clock.snapshot())
    }

    /// Expire timers at the caller's sampled clock without executing their DPCs.
    /// An interrupt notification is not evidence that a future deadline is due.
    pub fn run_due_expirations_at(&mut self, now: TimeSnapshot) -> Vec<TimerExpiry> {
        let mut fired = Vec::new();
        for t in self.timers.iter_mut() {
            if t.active && t.deadline.is_due(now) {
                t.signaled = true;
                fired.push(TimerExpiry {
                    timer_ptr: t.ptr,
                    generation: t.generation,
                    dpc_ptr: t.dpc_ptr,
                    dpc_resource: t.dpc_resource,
                });
                if t.period_100ns > 0 {
                    t.deadline = Deadline::Relative {
                        monotonic_100ns: now.monotonic_100ns.saturating_add(t.period_100ns),
                    };
                } else {
                    t.active = false;
                }
            }
        }
        fired
    }

    /// Compatibility helper for runtimes that only consume queued DPCs.
    pub fn run_due(&mut self, clock: &dyn Clock) -> Vec<u64> {
        self.run_due_expirations(clock)
            .into_iter()
            .filter_map(|expiry| expiry.dpc_ptr)
            .collect()
    }
}

#[cfg(test)]
#[path = "timer_delivery_tests.rs"]
mod delivery_tests;

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use alloc::vec;

    #[test]
    fn a_pit_shot_is_the_exact_quotient_for_every_delay() {
        let round_up = |n: u128, d: u128| n / d + u128::from(n % d != 0);
        let near_limit = PIT_LONGEST_DELAY_100NS - 20..PIT_LONGEST_DELAY_100NS + 20;
        let delays = (1..2_000).chain((2_000..600_000).step_by(37)).chain(near_limit)
            .chain([u64::MAX / 2, u64::MAX]);
        for delay in delays {
            let shot = pit_oneshot_for_deadline(0, delay, 0);
            let ticks = round_up(u128::from(delay) * u128::from(PIT_INPUT_HZ), 10_000_000).min(65_536);
            assert_eq!(u128::from(shot.ticks), ticks, "{delay}");
            let wake = round_up(ticks * 10_000_000, u128::from(PIT_INPUT_HZ));
            assert_eq!(u128::from(shot.wake_deadline_100ns), wake, "{delay}");
        }
    }

    #[test]
    fn pit_one_shot_rounds_up_and_honours_the_service_guard() {
        let one_tick = pit_oneshot_for_deadline(1_000, 1_001, 0);
        assert_eq!(one_tick.reload, 1);
        assert_eq!(one_tick.ticks, 1);
        assert!(one_tick.wake_deadline_100ns >= 1_001);
        assert!(!one_tick.chunked);

        let guarded = pit_oneshot_for_deadline(10_000, 10_001, 20_000);
        assert!(guarded.wake_deadline_100ns >= 30_000);
        assert!(!guarded.chunked);
    }

    #[test]
    fn pit_one_shot_chunks_unrepresentable_deadlines() {
        let shot = pit_oneshot_for_deadline(50, 10_000_000, 0);
        assert_eq!(shot.reload, 0);
        assert_eq!(shot.ticks, 65_536);
        assert!(shot.chunked);
        assert!(shot.wake_deadline_100ns > 50);
        assert!(shot.wake_deadline_100ns < 10_000_000);

        let next = pit_oneshot_for_deadline(shot.wake_deadline_100ns, 10_000_000, 0);
        assert_eq!(next.reload, 0);
        assert!(next.wake_deadline_100ns > shot.wake_deadline_100ns);
    }

    #[test]
    fn relative_timer_fires_and_queues_dpc() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.initialize(0x700);
        // -1_000_000 * 100ns = 100 ms relative.
        assert!(!tq.set(0x700, -1_000_000, 0, Some(0xD1), &clk));
        assert!(tq.is_active(0x700));

        clk.advance_ms(50);
        assert_eq!(tq.run_due(&clk), vec![]); // not due yet
        clk.advance_ms(60);
        assert_eq!(tq.run_due(&clk), vec![0xD1]); // fired, queues DPC
        assert!(tq.read_state(0x700)); // signaled
        assert!(!tq.is_active(0x700)); // one-shot done
        assert_eq!(tq.run_due(&clk), vec![]); // no double fire
    }

    #[test]
    fn absolute_timer_via_system_time() {
        let mut clk = FakeClock::new();
        clk.set_system_time(1_000);
        let mut tq = TimerQueue::new();
        tq.set(0x700, 5_000, 0, None, &clk); // absolute: 4000 ticks ahead
        clk.advance_100ns(3_999);
        assert!(tq.run_due(&clk).is_empty());
        clk.advance_100ns(2);
        tq.run_due(&clk);
        assert!(tq.read_state(0x700));
    }

    #[test]
    fn reset_invalidates_old_due() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -1_000, 0, Some(0xD1), &clk); // due at 1000
        let g0 = tq.generation(0x700).unwrap();
        clk.advance_100ns(500);
        // Reset to a later time before the first fired.
        assert!(tq.set(0x700, -2_000, 0, Some(0xD1), &clk)); // was active; due at 2500
        assert!(tq.generation(0x700).unwrap() > g0);
        clk.advance_100ns(1_000); // now 1500 — old due 1000 passed, new due 2500 not
        assert!(tq.run_due(&clk).is_empty());
        clk.advance_100ns(1_100); // now 2600
        assert_eq!(tq.run_due(&clk), vec![0xD1]);
    }

    #[test]
    fn periodic_timer_requeues() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -100, 1, Some(0xD1), &clk); // due ~100, period 1ms = 10000
        clk.advance_100ns(100);
        assert_eq!(tq.run_due(&clk), vec![0xD1]);
        assert!(tq.is_active(0x700)); // still active (periodic)
        clk.advance_100ns(10_000);
        assert_eq!(tq.run_due(&clk), vec![0xD1]); // fires again
    }

    #[test]
    fn expiry_keeps_the_set_generation_across_periods_and_reused_pointer() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -100, 1, Some(0xD1), &clk);
        let selected = tq.earliest_active_at(clk.snapshot()).unwrap();

        clk.advance_100ns(100);
        let first = tq.run_due_expirations(&clk)[0];
        assert_eq!(first.timer_ptr, selected.timer_ptr);
        assert_eq!(first.generation, selected.generation);
        assert_eq!(tq.generation(0x700), Some(first.generation));

        clk.advance_100ns(10_000);
        let periodic = tq.run_due_expirations(&clk)[0];
        assert_eq!(periodic.generation, first.generation);

        // Re-arm the same pointer with the same DPC. Pointer-only matching would
        // misidentify a delayed receipt from the old set as this new expiry.
        tq.set(0x700, -100, 0, Some(0xD1), &clk);
        let replacement = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_eq!(replacement.timer_ptr, first.timer_ptr);
        assert_ne!(replacement.generation, first.generation);
        clk.advance_100ns(100);
        let current = tq.run_due_expirations(&clk)[0];
        assert_eq!(current.generation, replacement.generation);
        assert_eq!(current.timer_ptr, first.timer_ptr);
        assert_eq!(current.dpc_ptr, first.dpc_ptr);
        assert_ne!(current, first);

        tq.clear();
        tq.set(0x700, -100, 0, Some(0xD1), &clk);
        let after_clear = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_ne!(after_clear.generation, current.generation);
        clk.advance_100ns(100);
        let recycled = tq.run_due_expirations(&clk)[0];
        assert_eq!(recycled.timer_ptr, first.timer_ptr);
        assert_ne!(recycled.generation, first.generation);
        assert_ne!(recycled.generation, current.generation);
    }

    #[test]
    fn queue_clear_never_reuses_a_previously_published_generation() {
        let clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -100, 0, None, &clk);
        let before = tq.generation(0x700).unwrap();
        tq.clear();
        tq.set(0x700, -100, 0, None, &clk);
        assert_ne!(tq.generation(0x700), Some(before));
    }

    #[test]
    fn every_expiry_names_the_device_of_the_last_set() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        let device = HostedDpcResourceIdentity::new(4, 7, 11, 2);
        assert!(device.is_some());
        tq.set_for_device(0x700, -10_000, 1, Some(0xD1), device, &clk);
        for _ in 0..2 {
            clk.advance_100ns(10_000);
            let fired = tq.run_due_expirations(&clk);
            assert_eq!(fired.iter().map(|expiry| expiry.dpc_resource).collect::<Vec<_>>(), [device]);
        }
        tq.set(0x700, -10_000, 0, Some(0xD1), &clk);
        clk.advance_100ns(10_000);
        assert_eq!(tq.run_due_expirations(&clk)[0].dpc_resource, None);
    }

    #[test]
    fn cancel_stops_a_timer() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -1_000, 0, Some(0xD1), &clk);
        assert!(tq.cancel(0x700)); // was active
        assert!(!tq.cancel(0x700)); // no longer active
        clk.advance_100ns(2_000);
        assert!(tq.run_due(&clk).is_empty()); // cancelled → no fire
    }

    #[test]
    fn expiration_reports_timer_without_dpc_and_tracks_next_deadline() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -1_000, 0, None, &clk);
        let generation = tq.generation(0x700).unwrap();
        tq.set(0x800, -2_000, 0, Some(0xD2), &clk);
        assert_eq!(tq.next_deadline(&clk), Some(1_000));

        clk.advance_100ns(1_000);
        assert_eq!(
            tq.run_due_expirations(&clk),
            vec![TimerExpiry {
                timer_ptr: 0x700,
                generation,
                dpc_ptr: None,
                dpc_resource: None,
            }]
        );
        assert_eq!(tq.next_deadline(&clk), Some(2_000));

        tq.clear();
        assert_eq!(tq.next_deadline(&clk), None);
        assert_eq!(tq.active_count(), 0);
    }

    #[test]
    fn authoritative_interrupt_time_expires_at_the_armed_boundary() {
        let clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        tq.set(0x700, -1_000, 0, Some(0xD1), &clk);
        let generation = tq.generation(0x700).unwrap();

        // The sampled clock is still one quantum behind, but the interrupt
        // owner knows that the armed deadline produced this delivery.
        assert!(tq.run_due_expirations(&clk).is_empty());
        let now = TimeSnapshot {
            monotonic_100ns: 1_000,
            system_time_100ns: 1_000,
            clock_generation: 0,
        };
        assert_eq!(
            tq.run_due_expirations_at(now),
            vec![TimerExpiry {
                timer_ptr: 0x700,
                generation,
                dpc_ptr: Some(0xD1),
                dpc_resource: None,
            }]
        );
        assert!(tq.run_due_expirations_at(now).is_empty());
    }

    #[test]
    fn absolute_timer_follows_forward_and_backward_system_clock_changes() {
        let mut clk = FakeClock::new();
        clk.set_system_time(1_000);
        let mut tq = TimerQueue::new();
        tq.set(0x700, 5_000, 0, None, &clk);
        assert_eq!(tq.next_deadline(&clk), Some(4_000));

        clk.advance_100ns(1_000);
        clk.set_system_time(6_000);
        assert_eq!(tq.next_deadline(&clk), Some(1_000));
        assert_eq!(tq.run_due_expirations(&clk).len(), 1);

        tq.set(0x800, 8_000, 0, None, &clk);
        assert_eq!(tq.next_deadline(&clk), Some(3_000));
        clk.set_system_time(2_000);
        assert_eq!(tq.next_deadline(&clk), Some(7_000));
        clk.advance_100ns(5_999);
        assert!(tq.run_due_expirations(&clk).is_empty());
        clk.advance_100ns(1);
        assert_eq!(tq.run_due_expirations(&clk).len(), 1);
    }

    #[test]
    fn earliest_active_snapshot_is_read_only_and_orders_equal_deadlines_by_identity() {
        let mut clk = FakeClock::new();
        let mut tq = TimerQueue::new();
        // Insert the higher identity first to prove the result does not depend
        // on insertion order. An inactive earlier timer must not be selected.
        tq.set(0x900, -1_000, 0, Some(0xD9), &clk);
        tq.set(0x700, -1_000, 1, Some(0xD7), &clk);
        tq.set(0x500, -500, 0, None, &clk);
        tq.cancel(0x500);
        let snapshot = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_eq!(snapshot, ActiveTimerSnapshot {
            timer_ptr: 0x700,
            generation: tq.generation(0x700).unwrap(),
            deadline: Deadline::Relative { monotonic_100ns: 1_000 },
            projected_monotonic_100ns: 1_000,
            period_100ns: 10_000,
            dpc_ptr: Some(0xD7),
        });
        assert_eq!(tq.earliest_active_at(clk.snapshot()), Some(snapshot));
        assert_eq!(tq.next_deadline(&clk), Some(snapshot.projected_monotonic_100ns));
        assert!(!tq.read_state(0x700));
        clk.advance_100ns(1_000);
        assert_eq!(tq.run_due_expirations(&clk).len(), 2);
        assert_eq!(tq.earliest_active_at(clk.snapshot()).unwrap().projected_monotonic_100ns,
            11_000);
        tq.set(0x700, -2_000, 0, Some(0xD8), &clk);
        let rearmed = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_eq!(rearmed.timer_ptr, 0x700);
        assert!(rearmed.generation > snapshot.generation);
        assert_eq!(rearmed.projected_monotonic_100ns, 3_000);
        assert_eq!(rearmed.dpc_ptr, Some(0xD8));
    }

    #[test]
    fn earliest_active_snapshot_projects_absolute_deadline_at_sample_time() {
        let mut clk = FakeClock::new();
        clk.set_system_time(1_000);
        let mut tq = TimerQueue::new();
        tq.set(0x700, 5_000, 0, None, &clk);
        let snapshot = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_eq!(snapshot.deadline,
            Deadline::Absolute { system_time_100ns: 5_000 });
        assert_eq!(snapshot.projected_monotonic_100ns, 4_000);
        clk.advance_100ns(1_000);
        clk.set_system_time(6_000);
        let overdue = tq.earliest_active_at(clk.snapshot()).unwrap();
        assert_eq!(overdue.projected_monotonic_100ns, 1_000);
        assert_eq!(overdue.timer_ptr, snapshot.timer_ptr);
        assert_eq!(overdue.generation, snapshot.generation);
        assert!(!tq.read_state(0x700));
    }

    #[test]
    fn relative_and_periodic_deadlines_ignore_later_system_clock_changes() {
        let mut clk = FakeClock::new();
        clk.set_system_time(10_000);
        let mut tq = TimerQueue::new();
        tq.set(0x700, -1_000, 1, None, &clk);

        clk.set_system_time(100);
        assert_eq!(tq.next_deadline(&clk), Some(1_000));
        clk.advance_100ns(1_000);
        assert_eq!(tq.run_due_expirations(&clk).len(), 1);
        assert_eq!(tq.next_deadline(&clk), Some(11_000));

        clk.set_system_time(50_000);
        clk.advance_100ns(9_999);
        assert!(tq.run_due_expirations(&clk).is_empty());
        clk.advance_100ns(1);
        assert_eq!(tq.run_due_expirations(&clk).len(), 1);
    }

    #[test]
    fn timer_generic_access_maps_to_native_rights() {
        assert_eq!(map_timer_access(0x8000_0000), 0x0002_0001);
        assert_eq!(map_timer_access(0x4000_0000), 0x0002_0002);
        assert_eq!(map_timer_access(0x2000_0000), 0x0012_0000);
        assert_eq!(map_timer_access(0x1000_0000), 0x001F_0003);
    }
}
