//! Checked PM half of `KeSetPriorityThread` and `KeSetBasePriorityThread`; native TCB work
//! precedes commit.

use crate::{
    ProcessManager, ThreadId, ThreadLifetime, ThreadSchedulingState, ThreadState,
    HIGH_PRIORITY, LOW_PRIORITY, LOW_REALTIME_PRIORITY, PROCESS_PRIORITY_CLASS_REALTIME,
    STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER, THREAD_BASE_PRIORITY_IDLE,
    THREAD_BASE_PRIORITY_LOWRT, THREAD_BASE_PRIORITY_MAX, THREAD_BASE_PRIORITY_MIN,
};

/// An increment of this size asks for the end of the range, whatever the process's base is.
const SATURATION_INCREMENT: i32 = (HIGH_PRIORITY + 1) / 2;

#[must_use = "commit only after the exact native TCB priority change is acknowledged"]
#[derive(Debug)]
pub struct KernelThreadPriorityPlan {
    manager: u64,
    ethread: Option<u64>,
    lifetime: ThreadLifetime,
    state: ThreadState,
    expected: ThreadSchedulingState,
    next: ThreadSchedulingState,
}

impl KernelThreadPriorityPlan {
    pub const fn lifetime(&self) -> ThreadLifetime { self.lifetime }
    pub const fn previous(&self) -> i32 { self.expected.priority }
    pub const fn next(&self) -> i32 { self.next.priority }
    /// Whether a native TCB must change before commit. An unstarted thread has no TCB yet: its
    /// first one takes the priority recorded here.
    pub const fn needs_scheduler_effect(&self) -> bool {
        !matches!(self.state, ThreadState::Terminated | ThreadState::Initialized)
    }
}

impl ThreadSchedulingState {
    /// `KiComputeNewPriority`: the priority without its outstanding boost and `adjustment` more.
    pub(crate) fn decayed_priority(&self, adjustment: i32) -> i32 {
        if self.priority >= LOW_REALTIME_PRIORITY {
            return self.priority;
        }
        (self.priority - i32::from(self.priority_decrement) - adjustment).max(self.base_priority)
    }

    fn with_priority(mut self, priority: i32) -> Self {
        self.priority_decrement = 0;
        if self.priority != priority {
            self.priority = priority;
            self.quantum = self.quantum_reset as i8;
        }
        self
    }

    /// `KeSetPriorityThread`.
    fn at_priority(self, priority: i32) -> Self {
        let lifted = priority == LOW_PRIORITY && self.base_priority != LOW_PRIORITY;
        self.with_priority(if lifted { LOW_PRIORITY + 1 } else { priority })
    }

    /// `KeSetBasePriorityThread`: `increment` counts from the process's base priority.
    fn at_base_increment(mut self, process_base: i32, increment: i32) -> Self {
        self.saturation = if increment.abs() >= SATURATION_INCREMENT {
            increment.signum() as i8
        } else {
            0
        };
        let range = if process_base >= LOW_REALTIME_PRIORITY {
            LOW_REALTIME_PRIORITY..=HIGH_PRIORITY
        } else {
            LOW_PRIORITY + 1..=LOW_REALTIME_PRIORITY - 1
        };
        let base = process_base.saturating_add(increment).clamp(*range.start(), *range.end());
        let priority = if process_base >= LOW_REALTIME_PRIORITY || self.saturation != 0 {
            base
        } else {
            (self.decayed_priority(0) + base - self.base_priority)
                .clamp(*range.start(), *range.end())
        };
        self.base_priority = base;
        self.with_priority(priority)
    }
}

impl ProcessManager {
    pub fn prepare_kernel_thread_priority(
        &mut self, ethread: u64, priority: i32,
    ) -> Result<KernelThreadPriorityPlan, u32> {
        if !(LOW_PRIORITY..=HIGH_PRIORITY).contains(&priority) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let tid = self.tid_for_kernel_thread_object(ethread).ok_or(STATUS_INVALID_HANDLE)?;
        // A terminated thread keeps its KTHREAD while it is referenced, and KeSetPriorityThread
        // updates it without a scheduler effect.
        if self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?.state == ThreadState::Initialized {
            return Err(STATUS_INVALID_HANDLE);
        }
        self.plan_thread_scheduling(tid, Some(ethread), |state| state.at_priority(priority))
    }

    /// `NtSetInformationThread(ThreadPriority)`.
    pub fn prepare_thread_priority(
        &mut self, tid: ThreadId, priority: i32,
    ) -> Result<KernelThreadPriorityPlan, u32> {
        if !(LOW_PRIORITY + 1..=HIGH_PRIORITY).contains(&priority) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.plan_thread_scheduling(tid, None, |state| state.at_priority(priority))
    }

    /// `NtSetInformationThread(ThreadBasePriority)`: `increment` is relative to the base priority
    /// of the thread's process. The caller's class decides which increments it may ask for.
    pub fn prepare_thread_base_priority(
        &mut self, tid: ThreadId, increment: i32, caller_class: u8,
    ) -> Result<KernelThreadPriorityPlan, u32> {
        let ordinary = (THREAD_BASE_PRIORITY_MIN..=THREAD_BASE_PRIORITY_MAX).contains(&increment)
            || increment == THREAD_BASE_PRIORITY_LOWRT + 1
            || increment == THREAD_BASE_PRIORITY_IDLE - 1;
        if !ordinary && caller_class != PROCESS_PRIORITY_CLASS_REALTIME {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let process_base = self.thread(tid)
            .and_then(|thread| self.process(thread.process_id))
            .ok_or(STATUS_INVALID_HANDLE)?
            .base_priority;
        self.plan_thread_scheduling(tid, None,
            |state| state.at_base_increment(process_base, increment))
    }

    /// `KeQueryBasePriorityThread`: the increment that the thread's base priority stands for.
    pub(crate) fn thread_base_priority_increment(&self, tid: ThreadId) -> Result<i32, u32> {
        let thread = self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?;
        if thread.saturation != 0 {
            return Ok(SATURATION_INCREMENT * i32::from(thread.saturation));
        }
        let process = self.process(thread.process_id).ok_or(STATUS_INVALID_HANDLE)?;
        Ok(thread.base_priority - process.base_priority)
    }

    fn plan_thread_scheduling(
        &mut self, tid: ThreadId, ethread: Option<u64>,
        change: impl FnOnce(ThreadSchedulingState) -> ThreadSchedulingState,
    ) -> Result<KernelThreadPriorityPlan, u32> {
        let expected = self.thread_scheduling_state(tid)?;
        let lifetime = self.thread_lifetime(tid).ok_or(STATUS_INVALID_HANDLE)?;
        let state = self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?.state;
        let manager = self.ensure_priority_plan_manager_identity()?;
        Ok(KernelThreadPriorityPlan {
            manager, ethread, lifetime, state, expected, next: change(expected),
        })
    }

    /// Validate the exact activation and captured scheduler state before any PM write.
    pub fn commit_kernel_thread_priority(
        &mut self, plan: KernelThreadPriorityPlan,
    ) -> Result<i32, u32> {
        self.commit_kernel_thread_priority_retained(&plan)
    }

    /// Checked commit that preserves the plan on a stale post-effect refusal.
    pub fn commit_kernel_thread_priority_retained(
        &mut self, plan: &KernelThreadPriorityPlan,
    ) -> Result<i32, u32> {
        let tid = plan.lifetime.thread_id();
        if self.priority_plan_manager_identity != plan.manager
            || plan.ethread.is_some_and(|ethread| {
                self.tid_for_kernel_thread_object(ethread) != Some(tid)
            })
            || !self.validate_thread_lifetime(plan.lifetime)
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        if self.thread(tid).is_none_or(|thread| thread.state != plan.state)
            || self.thread_scheduling_state(tid)? != plan.expected
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.threads.get_mut(&tid).unwrap().set_scheduling_state(plan.next);
        Ok(plan.expected.priority)
    }
}

#[cfg(test)]
#[path = "native_thread_priority_tests.rs"]
mod tests;
