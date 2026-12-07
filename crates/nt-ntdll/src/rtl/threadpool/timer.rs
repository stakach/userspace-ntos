//! Timer objects and the process timer queue (`TpAllocTimer`, `TpSetTimer`, `TpIsTimerSet`),
//! after Wine's `timerqueue`: one thread waits on an absolute and a relative NT notification
//! timer, each armed for the earliest due time of its list. Absolute due times run against the
//! system clock, relative ones and every periodic rearm against the monotonic clock.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::{Detail, Host, Object, Threadpool, STATUS_INVALID_PARAMETER, STATUS_SUCCESS};
use super::{Kind, WORKER_TIMEOUT_MS};

/// Wine's `MAXLONGLONG`: no due time.
const NEVER: u64 = i64::MAX as u64;
/// One millisecond in 100 ns units.
const MS: u64 = 10_000;

/// Which clock and list a pending timer belongs to.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Clock {
    Absolute,
    Relative,
}

#[derive(Debug, Default)]
pub(super) struct TimerQueue {
    objcount: u32,
    running: bool,
    /// Pending timers of each clock, in due order (ties keep their arrival order).
    absolute: Vec<usize>,
    relative: Vec<usize>,
}

impl TimerQueue {
    pub(super) const fn new() -> Self {
        Self {
            objcount: 0,
            running: false,
            absolute: Vec::new(),
            relative: Vec::new(),
        }
    }

    fn list(&mut self, clock: Clock) -> &mut Vec<usize> {
        match clock {
            Clock::Absolute => &mut self.absolute,
            Clock::Relative => &mut self.relative,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct TimerState {
    initialized: bool,
    /// `TpIsTimerSet`: a due time was given and not cleared, fired or not.
    set: bool,
    queued: Option<Clock>,
    timeout: u64,
    period: u32,
    window: u32,
}

fn timer(objects: &mut BTreeMap<usize, Object>, object: usize) -> &mut TimerState {
    match &mut objects.get_mut(&object).unwrap().detail {
        Detail::Timer(state) => state,
        _ => unreachable!("timer queue holds a non-timer object"),
    }
}

fn timeout(objects: &BTreeMap<usize, Object>, object: usize) -> u64 {
    match &objects[&object].detail {
        Detail::Timer(state) => state.timeout,
        _ => unreachable!("timer queue holds a non-timer object"),
    }
}

/// Insert after every timer due no later than `object`.
fn insert(list: &mut Vec<usize>, objects: &BTreeMap<usize, Object>, object: usize) {
    let due = timeout(objects, object);
    let at = list
        .iter()
        .position(|&other| due < timeout(objects, other))
        .unwrap_or(list.len());
    list.insert(at, object);
}

/// `get_next_timeout`: the latest due time that still lies within every earlier timer's
/// window, so timers whose windows overlap expire in one wake.
fn next_timeout(list: &[usize], objects: &BTreeMap<usize, Object>) -> u64 {
    let (mut lower, mut upper) = (NEVER, NEVER);
    for &object in list {
        let Detail::Timer(state) = &objects[&object].detail else {
            unreachable!("timer queue holds a non-timer object");
        };
        if state.timeout >= upper {
            break;
        }
        lower = state.timeout;
        upper = upper.min(lower.saturating_add(u64::from(state.window) * MS));
    }
    lower
}

impl Threadpool {
    /// `tp_timerqueue_lock`: start the queue thread with the first timer.
    pub(super) fn timer_queue_lock(&mut self, host: &mut impl Host) -> Result<TimerState, u32> {
        if !self.timers.running {
            let status = host.start_timer_queue();
            if status != STATUS_SUCCESS {
                return Err(status);
            }
            self.timers.running = true;
        }
        self.timers.objcount += 1;
        Ok(TimerState {
            initialized: true,
            ..TimerState::default()
        })
    }

    /// `tp_timerqueue_unlock`: leave the queue; the last timer re-arms it for the thread's
    /// idle timeout.
    pub(super) fn timer_queue_unlock(&mut self, object: usize, host: &mut impl Host) {
        let state = timer(&mut self.objects, object);
        if !state.initialized {
            return;
        }
        state.initialized = false;
        if let Some(clock) = state.queued.take() {
            self.timers.list(clock).retain(|&queued| queued != object);
        }
        self.timers.objcount -= 1;
        if self.timers.objcount == 0 {
            let now = host.monotonic_time();
            self.update_timers(now, host);
        }
    }

    /// `TpSetTimer`: `due` is an NT due time (positive absolute, negative relative, zero now)
    /// or `None` to cancel; `period` and `window` are milliseconds.
    pub fn set_timer(
        &mut self,
        object: usize,
        due: Option<i64>,
        period: u32,
        window: u32,
        host: &mut impl Host,
    ) -> Result<(), u32> {
        if self
            .objects
            .get(&object)
            .is_none_or(|state| state.kind != Kind::Timer || state.shutdown)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let now = host.monotonic_time();
        let (target, submit) = match due {
            None => (None, false),
            Some(due) if due > 0 => (Some((due as u64, Clock::Absolute)), false),
            Some(due) if due < 0 => (Some((now + due.unsigned_abs(), Clock::Relative)), false),
            Some(_) if period == 0 => (None, true),
            Some(_) => (Some((now + u64::from(period) * MS, Clock::Relative)), true),
        };
        let state = timer(&mut self.objects, object);
        state.set = due.is_some();
        if let Some(clock) = state.queued.take() {
            self.timers.list(clock).retain(|&queued| queued != object);
        }
        if let Some((timeout, clock)) = target {
            let state = timer(&mut self.objects, object);
            (state.timeout, state.period, state.window) = (timeout, period, window);
            state.queued = Some(clock);
            let list = self.timers.list(clock);
            insert(list, &self.objects, object);
            if list.first() == Some(&object) {
                self.update_timers(now, host);
            }
        }
        if submit {
            self.submit(object, false, host);
        }
        Ok(())
    }

    /// `TpIsTimerSet`.
    pub fn is_timer_set(&self, object: usize) -> Result<bool, u32> {
        match self.objects.get(&object).map(|state| &state.detail) {
            Some(Detail::Timer(state)) => Ok(state.set),
            _ => Err(STATUS_INVALID_PARAMETER),
        }
    }

    /// One round of the timer-queue thread after a wake: submit every expired timer, rearm
    /// periodic ones, and arm both NT timers for the next due times.
    pub fn run_timer_queue(&mut self, host: &mut impl Host) {
        let absolute_now = host.system_time();
        let now = host.monotonic_time();
        self.submit_expired_timers(Clock::Absolute, absolute_now, now, host);
        self.submit_expired_timers(Clock::Relative, now, now, host);
        self.update_timers(now, host);
    }

    /// Whether the woken timer-queue thread leaves: no timer exists. A later timer starts a
    /// new thread.
    pub fn timer_queue_exit(&mut self) -> bool {
        if self.timers.objcount != 0 {
            return false;
        }
        self.timers.running = false;
        true
    }

    /// `submit_expired_timers`: a periodic timer moves to the relative list one period after
    /// its due time (or after now, for an absolute one), never at or before now.
    fn submit_expired_timers(
        &mut self,
        clock: Clock,
        queue_now: u64,
        now: u64,
        host: &mut impl Host,
    ) {
        while let Some(&object) = self.timers.list(clock).first() {
            let state = timer(&mut self.objects, object);
            if state.timeout > queue_now {
                return;
            }
            self.timers.list(clock).remove(0);
            state.queued = None;
            self.submit(object, false, host);
            let shutdown = self.objects[&object].shutdown;
            let state = timer(&mut self.objects, object);
            if state.period != 0 && !shutdown {
                let base = if clock == Clock::Absolute {
                    now
                } else {
                    state.timeout
                };
                state.timeout = (base + u64::from(state.period) * MS).max(now + 1);
                state.queued = Some(Clock::Relative);
                insert(&mut self.timers.relative, &self.objects, object);
            }
        }
    }

    /// `update_timers`: arm the absolute timer for its list's next due time and the relative
    /// one for its list's, or for the idle timeout once no timer exists.
    fn update_timers(&mut self, now: u64, host: &mut impl Host) {
        let absolute = next_timeout(&self.timers.absolute, &self.objects);
        let relative = if self.timers.objcount != 0 {
            let due = next_timeout(&self.timers.relative, &self.objects);
            if due > now {
                (now as i64).saturating_sub(due as i64)
            } else {
                0
            }
        } else {
            -i64::from(WORKER_TIMEOUT_MS) * MS as i64
        };
        host.arm_timer_queue(absolute, relative);
    }
}
