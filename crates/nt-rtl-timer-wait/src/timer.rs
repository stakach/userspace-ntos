//! The timer queues of a process.

use crate::{
    slots::{Full, SlotTable},
    CompletionMode, DeletePlan, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
};
use nt_rtl_work_item::WorkItemFlags;

const QUEUE_KIND: u8 = 1;
const TIMER_KIND: u8 = 2;

const TIMER_WORK_FLAGS: u32 = WorkItemFlags::EXECUTE_IN_IO_THREAD.bits()
    | WorkItemFlags::EXECUTE_LONG_FUNCTION.bits()
    | WorkItemFlags::EXECUTE_IN_PERSISTENT_THREAD.bits()
    | WorkItemFlags::TRANSFER_IMPERSONATION.bits();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimerSpec {
    pub callback: u64,
    pub context: u64,
    pub due_ms: u32,
    pub period_ms: u32,
    pub flags: WorkItemFlags,
}

/// Why no timer was created.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    /// The table of timers needs more room first.
    Full(Full),
    Status(u32),
}

/// Whether the scheduler sleeps past the deadline of the timer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WakeScheduler(pub bool);

pub struct Queue {
    /// Being deleted: it accepts no timer, and it ends with its last callback.
    deleting: bool,
    completion_event: Option<u64>,
    timers: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Armed,
    /// A timer without a period that has fired.
    Dormant,
    /// Being deleted: it ends with its last callback.
    Deleting,
}

pub struct Timer {
    queue: u64,
    phase: Phase,
    callback: u64,
    context: u64,
    deadline_ms: u64,
    /// Orders timers that are due at the same time.
    sequence: u64,
    period_ms: u32,
    flags: WorkItemFlags,
    callbacks: u32,
    completion_event: Option<u64>,
}

/// Permission to report the end of one callback.
#[derive(Debug, Eq, PartialEq)]
pub struct CallbackTicket(u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DispatchKind {
    /// The scheduler calls it itself.
    Inline,
    QueueWork(WorkItemFlags),
}

/// A callback that is due.
#[derive(Debug, Eq, PartialEq)]
pub struct Dispatch {
    pub callback: u64,
    pub context: u64,
    pub kind: DispatchKind,
    pub ticket: CallbackTicket,
}

/// What the scheduler does next.
#[derive(Debug, Eq, PartialEq)]
pub enum Next {
    Dispatch(Dispatch),
    /// Sleep this long at most, or until a timer is armed.
    Sleep(Option<u32>),
}

/// The events to signal after a callback: that of the timer, and that of its queue.
pub type CompletionEvents = [Option<u64>; 2];

pub struct TimerQueues {
    queues: SlotTable<Queue>,
    timers: SlotTable<Timer>,
    default_queue: u64,
    next_sequence: u64,
}

impl Default for TimerQueues {
    fn default() -> Self {
        Self::new()
    }
}

impl TimerQueues {
    pub const fn new() -> Self {
        Self {
            queues: SlotTable::new(QUEUE_KIND),
            timers: SlotTable::new(TIMER_KIND),
            default_queue: 0,
            next_sequence: 0,
        }
    }

    /// The table that [`Self::create_queue`] needs room in.
    pub fn queue_table(&mut self) -> &mut SlotTable<Queue> {
        &mut self.queues
    }

    /// The table that [`Self::create_timer`] needs room in.
    pub fn timer_table(&mut self) -> &mut SlotTable<Timer> {
        &mut self.timers
    }

    pub fn create_queue(&mut self) -> Result<u64, Full> {
        self.queues.insert_with(|_| Queue {
            deleting: false,
            completion_event: None,
            timers: 0,
        })
    }

    /// The queue of the timers that name none.
    pub fn default_queue(&mut self) -> Result<u64, Full> {
        if self.default_queue == 0 {
            self.default_queue = self.create_queue()?;
        }
        Ok(self.default_queue)
    }

    pub fn create_timer(
        &mut self,
        queue_token: u64,
        now_ms: u64,
        spec: TimerSpec,
    ) -> Result<(u64, WakeScheduler), Refusal> {
        let queue = self
            .queues
            .get_mut(queue_token)
            .filter(|queue| !queue.deleting)
            .ok_or(Refusal::Status(STATUS_INVALID_HANDLE))?;
        if spec.callback == 0 {
            return Err(Refusal::Status(STATUS_INVALID_PARAMETER));
        }
        let deadline_ms = now_ms.saturating_add(spec.due_ms.into());
        let sequence = self.next_sequence;
        let token = self
            .timers
            .insert_with(|_| Timer {
                queue: queue_token,
                phase: Phase::Armed,
                callback: spec.callback,
                context: spec.context,
                deadline_ms,
                sequence,
                period_ms: spec.period_ms,
                flags: spec.flags,
                callbacks: 0,
                completion_event: None,
            })
            .map_err(Refusal::Full)?;
        queue.timers += 1;
        self.next_sequence += 1;
        Ok((token, self.wake_for(token)))
    }

    /// Change the time of a timer. One that has fired for the last time stays as it is.
    pub fn update_timer(
        &mut self,
        token: u64,
        now_ms: u64,
        due_ms: u32,
        period_ms: u32,
    ) -> Result<WakeScheduler, u32> {
        let timer = self
            .timers
            .get_mut(token)
            .filter(|timer| timer.phase != Phase::Deleting)
            .ok_or(STATUS_INVALID_HANDLE)?;
        if timer.phase == Phase::Dormant {
            return Ok(WakeScheduler(false));
        }
        timer.deadline_ms = now_ms.saturating_add(due_ms.into());
        timer.period_ms = period_ms;
        timer.sequence = self.next_sequence;
        self.next_sequence += 1;
        Ok(self.wake_for(token))
    }

    /// Whether the timer, or a timer of the queue, runs a callback.
    pub fn has_callback(&self, token: u64) -> bool {
        self.timers
            .get(token)
            .is_some_and(|timer| timer.callbacks != 0)
            || self.queues.get(token).is_some()
                && self
                    .timers
                    .iter()
                    .any(|(_, timer)| timer.queue == token && timer.callbacks != 0)
    }

    pub fn delete_timer(&mut self, token: u64, mode: CompletionMode) -> Result<DeletePlan, u32> {
        let timer = self
            .timers
            .get_mut(token)
            .filter(|timer| timer.phase != Phase::Deleting)
            .ok_or(STATUS_INVALID_HANDLE)?;
        let idle = timer.callbacks == 0;
        if idle {
            let queue = timer.queue;
            self.timers.remove(token);
            self.queues
                .get_mut(queue)
                .expect("a timer has a queue")
                .timers -= 1;
        } else {
            timer.phase = Phase::Deleting;
            timer.completion_event = mode.event();
        }
        Ok(DeletePlan::timer(mode, idle))
    }

    pub fn delete_queue(&mut self, token: u64, mode: CompletionMode) -> Result<DeletePlan, u32> {
        let queue = self
            .queues
            .get_mut(token)
            .filter(|queue| !queue.deleting)
            .ok_or(STATUS_INVALID_HANDLE)?;
        queue.deleting = true;
        queue.completion_event = mode.event();
        if self.default_queue == token {
            self.default_queue = 0;
        }
        let mut ended = 0;
        self.timers.retain(|timer| {
            if timer.queue != token {
                return true;
            }
            timer.phase = Phase::Deleting;
            ended += usize::from(timer.callbacks == 0);
            timer.callbacks != 0
        });
        let queue = self.queues.get_mut(token).expect("found above");
        queue.timers -= ended;
        let idle = queue.timers == 0;
        if idle {
            self.queues.remove(token);
        }
        Ok(DeletePlan::queue(mode, idle))
    }

    /// Take the first callback that is due, or tell how long there is none.
    pub fn next(&mut self, now_ms: u64) -> Next {
        let Some((token, deadline_ms)) = self.head() else {
            return Next::Sleep(None);
        };
        if deadline_ms > now_ms {
            return Next::Sleep(Some(
                u32::try_from(deadline_ms - now_ms).unwrap_or(u32::MAX),
            ));
        }
        let timer = self.timers.get_mut(token).expect("the first timer exists");
        timer.callbacks += 1;
        if timer.period_ms == 0 {
            timer.phase = Phase::Dormant;
        } else {
            let period_ms = u64::from(timer.period_ms);
            let cadence = deadline_ms.saturating_add(period_ms);
            timer.deadline_ms = if cadence < now_ms {
                now_ms.saturating_add(period_ms)
            } else {
                cadence
            };
            timer.sequence = self.next_sequence;
            self.next_sequence += 1;
        }
        let kind = if timer.flags.contains(WorkItemFlags::EXECUTE_IN_TIMER_THREAD) {
            DispatchKind::Inline
        } else {
            let flags = timer.flags.bits() & TIMER_WORK_FLAGS;
            DispatchKind::QueueWork(WorkItemFlags::from_bits_retain(flags))
        };
        Next::Dispatch(Dispatch {
            callback: timer.callback,
            context: timer.context,
            kind,
            ticket: CallbackTicket(token),
        })
    }

    /// A callback has returned, or could not be queued.
    pub fn callback_finished(&mut self, ticket: CallbackTicket) -> CompletionEvents {
        let CallbackTicket(token) = ticket;
        let timer = self
            .timers
            .get_mut(token)
            .expect("a timer waits for its callbacks");
        timer.callbacks -= 1;
        if timer.phase != Phase::Deleting || timer.callbacks != 0 {
            return [None; 2];
        }
        let (queue_token, timer_event) = (timer.queue, timer.completion_event);
        self.timers.remove(token);
        let queue = self
            .queues
            .get_mut(queue_token)
            .expect("a queue waits for its timers");
        queue.timers -= 1;
        if !queue.deleting || queue.timers != 0 {
            return [timer_event, None];
        }
        let queue_event = queue.completion_event;
        self.queues.remove(queue_token);
        [timer_event, queue_event]
    }

    /// The timer that is due first.
    fn head(&self) -> Option<(u64, u64)> {
        self.timers
            .iter()
            .filter(|(_, timer)| timer.phase == Phase::Armed)
            .min_by_key(|(_, timer)| (timer.deadline_ms, timer.sequence))
            .map(|(token, timer)| (token, timer.deadline_ms))
    }

    fn wake_for(&self, token: u64) -> WakeScheduler {
        WakeScheduler(self.head().is_some_and(|(head, _)| head == token))
    }
}
