//! Process and thread scheduling projection for `PsSetProcessPriorityByClass`.

use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use crate::{
    job::JobId, ProcessId, ProcessManager, ProcessState, ThreadId, ThreadLifetime, ThreadState,
    HIGH_PRIORITY, LOW_PRIORITY, LOW_REALTIME_PRIORITY, PROCESS_PRIORITY_CLASS_IDLE,
    STATUS_INSUFFICIENT_RESOURCES, STATUS_INVALID_HANDLE, STATUS_INVALID_PARAMETER,
};

const CLASS_BASE_PRIORITIES: [i32; 7] = [8, 4, 8, 13, 24, 6, 10];
const JOB_SCHEDULING_QUANTUMS: [u8; 10] = [6, 12, 18, 24, 30, 36, 42, 48, 54, 60];
const MEMORY_PRIORITY_BACKGROUND: u8 = 0;
const MEMORY_PRIORITY_FOREGROUND: u8 = 2;
static NEXT_MANAGER: AtomicU64 = AtomicU64::new(1);

/// The admitted `PsChangeQuantumTable` selection supplied by the executive scheduler owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessPriorityQuantumPolicy {
    pub foreground_quantums: [u8; 3],
    pub priority_separation: u8,
    pub use_job_scheduling_classes: bool,
}

impl ProcessPriorityQuantumPolicy {
    /// Select the ReactOS quantum table from the admitted
    /// `PriorityControl\Win32PrioritySeparation` DWORD and the memory manager's NT-as-system
    /// classification. This is a pure selection; the executive must supply both live inputs.
    pub fn from_priority_separation(raw: u32, nt_as_system: bool) -> Self {
        let separation = ((raw & 3) as u8).min(2);
        let fixed = match raw & 0x0c {
            0x04 => false,
            0x08 => true,
            _ => nt_as_system,
        };
        let long = match raw & 0x30 {
            0x10 => true,
            0x20 => false,
            _ => nt_as_system,
        };
        let foreground_quantums = match (fixed, long) {
            (false, false) => [6, 12, 18],
            (false, true) => [12, 24, 36],
            (true, false) => [18, 18, 18],
            (true, true) => [36, 36, 36],
        };
        Self {
            foreground_quantums,
            priority_separation: separation,
            use_job_scheduling_classes: fixed && long,
        }
    }

    fn validate(self) -> Result<(), u32> {
        if self.priority_separation > 2
            || self.foreground_quantums.iter().any(|&quantum| quantum == 0 || quantum > i8::MAX as u8)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        Ok(())
    }
}

/// Ps-owned process scheduler values; class and base priority remain separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessSchedulingState {
    pub priority_class: u8,
    pub base_priority: i32,
    pub quantum_reset: u8,
    pub memory_priority: u8,
}

/// Ps-owned thread scheduler values beneath a live ETHREAD identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSchedulingState {
    pub base_priority: i32,
    pub priority: i32,
    pub quantum_reset: u8,
    pub quantum: i8,
    pub priority_decrement: i8,
    pub saturation: i8,
}

/// One exact ETHREAD activation and its proposed scheduler projection. The executive can use
/// this to apply the physical TCB transition before committing Process Manager state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadPriorityByClassEffect {
    lifetime: ThreadLifetime,
    kernel_object: Option<u64>,
    expected: ThreadSchedulingState,
    next: ThreadSchedulingState,
    state: ThreadState,
}

impl ThreadPriorityByClassEffect {
    pub const fn lifetime(&self) -> ThreadLifetime {
        self.lifetime
    }
    pub const fn kernel_object(&self) -> Option<u64> {
        self.kernel_object
    }
    pub const fn state(&self) -> ThreadState {
        self.state
    }
    pub const fn expected(&self) -> ThreadSchedulingState {
        self.expected
    }
    pub const fn next(&self) -> ThreadSchedulingState {
        self.next
    }
}

/// Checked scheduler transition. Its private owner and snapshots prevent a stale or foreign
/// plan from partially changing PM after native TCB work has been reserved.
#[must_use = "commit only after the exact native scheduler effects have completed"]
#[derive(Debug)]
pub struct ProcessPriorityByClassPlan {
    manager: u64,
    eprocess: Option<u64>,
    pid: ProcessId,
    creation_sequence: u64,
    process_state: ProcessState,
    expected: ProcessSchedulingState,
    next: ProcessSchedulingState,
    threads: Vec<ThreadPriorityByClassEffect>,
    job: Option<JobId>,
    job_scheduling_class: Option<u32>,
}

impl ProcessPriorityByClassPlan {
    pub const fn next_process_state(&self) -> ProcessSchedulingState {
        self.next
    }
    pub fn thread_effects(&self) -> &[ThreadPriorityByClassEffect] {
        &self.threads
    }
}

impl crate::NtThread {
    pub(crate) fn scheduling_state(&self) -> ThreadSchedulingState {
        ThreadSchedulingState {
            base_priority: self.base_priority,
            priority: self.priority,
            quantum_reset: self.quantum_reset,
            quantum: self.quantum,
            priority_decrement: self.priority_decrement,
            saturation: self.saturation,
        }
    }

    pub(crate) fn set_scheduling_state(&mut self, state: ThreadSchedulingState) {
        self.base_priority = state.base_priority;
        self.priority = state.priority;
        self.quantum_reset = state.quantum_reset;
        self.quantum = state.quantum;
        self.priority_decrement = state.priority_decrement;
        self.saturation = state.saturation;
    }
}

impl crate::NtProcess {
    fn scheduling_state(&self) -> ProcessSchedulingState {
        ProcessSchedulingState {
            priority_class: self.priority_class,
            base_priority: self.base_priority,
            quantum_reset: self.quantum_reset,
            memory_priority: self.memory_priority,
        }
    }
}

/// The base priority of a process with this class, where the class exists.
pub(crate) fn class_base_priority(priority_class: u8) -> Option<i32> {
    CLASS_BASE_PRIORITIES.get(usize::from(priority_class)).copied()
}

pub(crate) fn is_foreground(memory_priority: u8) -> bool {
    memory_priority == MEMORY_PRIORITY_FOREGROUND
}

impl ProcessManager {
    pub(crate) fn ensure_priority_plan_manager_identity(&mut self) -> Result<u64, u32> {
        if self.priority_plan_manager_identity == 0 {
            self.priority_plan_manager_identity = NEXT_MANAGER
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |value| {
                    value.checked_add(1)
                })
                .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        }
        Ok(self.priority_plan_manager_identity)
    }

    pub fn quantum_policy(&self) -> Option<ProcessPriorityQuantumPolicy> {
        self.quantum_policy
    }

    pub fn set_quantum_policy(&mut self, policy: ProcessPriorityQuantumPolicy) -> Result<(), u32> {
        policy.validate()?;
        self.quantum_policy = Some(policy);
        Ok(())
    }

    pub fn process_scheduling_state_for_kernel_object(
        &self,
        eprocess: u64,
    ) -> Result<ProcessSchedulingState, u32> {
        let pid = self
            .pid_for_kernel_process_object(eprocess)
            .ok_or(STATUS_INVALID_HANDLE)?;
        Ok(self.process(pid).ok_or(STATUS_INVALID_HANDLE)?.scheduling_state())
    }

    pub fn thread_scheduling_state(&self, tid: ThreadId) -> Result<ThreadSchedulingState, u32> {
        Ok(self.thread(tid).ok_or(STATUS_INVALID_HANDLE)?.scheduling_state())
    }

    /// Compute ReactOS's mode and class transition without changing PM state. The caller owns
    /// native effect reservation and TCB updates before checked commit.
    pub fn prepare_process_priority_by_class_for_kernel_object(
        &mut self,
        eprocess: u64,
        mode: u32,
        policy: ProcessPriorityQuantumPolicy,
    ) -> Result<ProcessPriorityByClassPlan, u32> {
        let pid = self
            .pid_for_kernel_process_object(eprocess)
            .ok_or(STATUS_INVALID_HANDLE)?;
        // PsSetProcessPriorityByClass has no state check: a referenced EPROCESS of an exiting or
        // terminated process is updated like any other, and its terminated threads carry no
        // scheduler effect.
        let class = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?.priority_class;
        self.prepare_process_priority_class(pid, class, mode, policy)
    }

    /// `NtSetInformationProcess(ProcessPriorityClass)`: the class is stored and applied in one
    /// step. With the process's own class this is `PsSetProcessPriorityByClass`.
    pub fn prepare_process_priority_class(
        &mut self,
        pid: ProcessId,
        priority_class: u8,
        mode: u32,
        policy: ProcessPriorityQuantumPolicy,
    ) -> Result<ProcessPriorityByClassPlan, u32> {
        if mode > 2 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        policy.validate()?;
        let expected = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?.scheduling_state();
        let mut next = expected;
        next.priority_class = priority_class;
        next.base_priority = class_base_priority(priority_class).ok_or(STATUS_INVALID_PARAMETER)?;
        next.memory_priority = match mode {
            0 => MEMORY_PRIORITY_FOREGROUND,
            1 => MEMORY_PRIORITY_BACKGROUND,
            _ => expected.memory_priority,
        };
        let mut job_scheduling_class = None;
        // KeSetPriorityAndQuantumProcess returns at once when the computed base equals the
        // current one, before quantum or thread changes.
        if next.base_priority != expected.base_priority {
            let separation = if mode == 0 { usize::from(policy.priority_separation) } else { 0 };
            next.quantum_reset = if priority_class == PROCESS_PRIORITY_CLASS_IDLE {
                6
            } else if let Some(job) =
                self.jobs.job_for_process(pid).filter(|_| policy.use_job_scheduling_classes)
            {
                let limits = self.jobs.basic_limits(job)?;
                job_scheduling_class = Some(limits.scheduling_class);
                *JOB_SCHEDULING_QUANTUMS
                    .get(limits.scheduling_class as usize)
                    .ok_or(STATUS_INVALID_PARAMETER)?
            } else {
                policy.foreground_quantums[separation]
            };
        }
        self.plan_process_scheduling(pid, expected, next, job_scheduling_class)
    }

    /// `NtSetInformationProcess(ProcessBasePriority)`: the class and the quantum stay.
    pub fn prepare_process_base_priority(
        &mut self,
        pid: ProcessId,
        base_priority: i32,
        foreground: bool,
    ) -> Result<ProcessPriorityByClassPlan, u32> {
        if !(LOW_PRIORITY + 1..=HIGH_PRIORITY).contains(&base_priority) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let expected = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?.scheduling_state();
        let next = ProcessSchedulingState {
            base_priority,
            memory_priority: if foreground {
                MEMORY_PRIORITY_FOREGROUND
            } else {
                MEMORY_PRIORITY_BACKGROUND
            },
            ..expected
        };
        self.plan_process_scheduling(pid, expected, next, None)
    }

    /// `KeSetPriorityAndQuantumProcess`: every thread moves with the base of its process.
    fn plan_process_scheduling(
        &mut self,
        pid: ProcessId,
        expected: ProcessSchedulingState,
        next: ProcessSchedulingState,
        job_scheduling_class: Option<u32>,
    ) -> Result<ProcessPriorityByClassPlan, u32> {
        let process = self.process(pid).ok_or(STATUS_INVALID_HANDLE)?;
        let base_priority = next.base_priority;
        let eprocess = process.kernel_process_object;
        let job = self.jobs.job_for_process(pid);
        let mut threads = Vec::new();
        threads
            .try_reserve_exact(process.threads.len())
            .map_err(|_| STATUS_INSUFFICIENT_RESOURCES)?;
        for tid in &process.threads {
            let thread = self.threads.get(tid).ok_or(STATUS_INVALID_HANDLE)?;
            if thread.process_id != pid {
                return Err(STATUS_INVALID_HANDLE);
            }
            let next_base = if base_priority == process.base_priority {
                thread.base_priority
            } else {
                let candidate = thread.base_priority + (base_priority - process.base_priority);
                if base_priority >= LOW_REALTIME_PRIORITY {
                    candidate.clamp(LOW_REALTIME_PRIORITY, HIGH_PRIORITY)
                } else {
                    candidate.clamp(1, LOW_REALTIME_PRIORITY - 1)
                }
            };
            let expected_thread = thread.scheduling_state();
            // KeSetPriorityAndQuantumProcess changes QuantumReset before checking saturation.
            // Within the same priority range a saturated thread retains its priority, current
            // quantum, and decrement; crossing ranges permits a saturated priority transition.
            let mut next_thread = expected_thread;
            if base_priority != process.base_priority {
                next_thread.quantum_reset = next.quantum_reset;
                let apply_priority = thread.saturation == 0
                    || if base_priority >= LOW_REALTIME_PRIORITY {
                        process.base_priority < LOW_REALTIME_PRIORITY
                    } else {
                        process.base_priority >= LOW_REALTIME_PRIORITY
                    };
                if apply_priority {
                    let selected_base = match thread.saturation.cmp(&0) {
                        core::cmp::Ordering::Greater if base_priority >= LOW_REALTIME_PRIORITY => HIGH_PRIORITY,
                        core::cmp::Ordering::Greater => LOW_REALTIME_PRIORITY - 1,
                        core::cmp::Ordering::Less if base_priority >= LOW_REALTIME_PRIORITY => LOW_REALTIME_PRIORITY,
                        core::cmp::Ordering::Less => 1,
                        core::cmp::Ordering::Equal => next_base,
                    };
                    next_thread.base_priority = selected_base;
                    next_thread.priority = selected_base;
                    next_thread.quantum = next_thread.quantum_reset as i8;
                    next_thread.priority_decrement = 0;
                }
            }
            threads.push(ThreadPriorityByClassEffect {
                lifetime: ThreadLifetime {
                    thread_id: *tid,
                    process_id: pid,
                    generation: thread.activation_generation,
                },
                kernel_object: thread.kernel_thread_object,
                expected: expected_thread,
                next: next_thread,
                state: thread.state,
            });
        }
        let creation_sequence = process.creation_sequence;
        let process_state = process.state;

        let manager = self.ensure_priority_plan_manager_identity()?;
        Ok(ProcessPriorityByClassPlan {
            manager,
            eprocess,
            pid,
            creation_sequence,
            process_state,
            expected,
            next,
            threads,
            job,
            job_scheduling_class,
        })
    }

    /// Revalidate every process/thread input before changing any PM scheduler value.
    pub fn commit_process_priority_by_class(
        &mut self,
        plan: ProcessPriorityByClassPlan,
    ) -> Result<(), u32> {
        self.commit_process_priority_by_class_retained(&plan)
    }

    /// Checked commit that leaves the caller's plan owned across a stale post-effect refusal.
    pub fn commit_process_priority_by_class_retained(
        &mut self,
        plan: &ProcessPriorityByClassPlan,
    ) -> Result<(), u32> {
        if self.priority_plan_manager_identity != plan.manager
            || plan.eprocess.is_some_and(|eprocess| {
                self.pid_for_kernel_process_object(eprocess) != Some(plan.pid)
            })
        {
            return Err(STATUS_INVALID_HANDLE);
        }
        let process = self.process(plan.pid).ok_or(STATUS_INVALID_HANDLE)?;
        if process.creation_sequence != plan.creation_sequence
            || process.state != plan.process_state
            || process.scheduling_state() != plan.expected
            || process.threads.len() != plan.threads.len()
            || self.jobs.job_for_process(plan.pid) != plan.job
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        if let Some(expected_class) = plan.job_scheduling_class {
            let job = self
                .jobs
                .job_for_process(plan.pid)
                .ok_or(STATUS_INVALID_PARAMETER)?;
            let limits = self.jobs.basic_limits(job)?;
            if limits.scheduling_class != expected_class {
                return Err(STATUS_INVALID_PARAMETER);
            }
        }
        for (index, effect) in plan.threads.iter().enumerate() {
            if process.threads.get(index) != Some(&effect.lifetime.thread_id()) {
                return Err(STATUS_INVALID_PARAMETER);
            }
            let thread = self
                .thread(effect.lifetime.thread_id())
                .ok_or(STATUS_INVALID_HANDLE)?;
            if thread.process_id != plan.pid
                || thread.activation_generation != effect.lifetime.generation()
                || thread.kernel_thread_object != effect.kernel_object
                || thread.state != effect.state
                || thread.scheduling_state() != effect.expected
            {
                return Err(STATUS_INVALID_PARAMETER);
            }
        }

        let process = self.processes.get_mut(&plan.pid).unwrap();
        process.priority_class = plan.next.priority_class;
        process.base_priority = plan.next.base_priority;
        process.quantum_reset = plan.next.quantum_reset;
        process.memory_priority = plan.next.memory_priority;
        for effect in &plan.threads {
            self.threads
                .get_mut(&effect.lifetime.thread_id())
                .unwrap()
                .set_scheduling_state(effect.next);
        }
        Ok(())
    }

    /// Domain-only convenience path for callers with no separate native TCB effects.
    pub fn set_process_priority_by_class_for_kernel_object(
        &mut self,
        eprocess: u64,
        mode: u32,
        policy: ProcessPriorityQuantumPolicy,
    ) -> Result<(), u32> {
        let plan =
            self.prepare_process_priority_by_class_for_kernel_object(eprocess, mode, policy)?;
        self.commit_process_priority_by_class(plan)
    }
}

#[cfg(test)]
mod reactos_scheduler_regressions {
    use super::*;
    use crate::{PROCESS_PRIORITY_CLASS_HIGH, PROCESS_PRIORITY_CLASS_REALTIME};

    fn policy() -> ProcessPriorityQuantumPolicy {
        ProcessPriorityQuantumPolicy {
            foreground_quantums: [12, 18, 24],
            priority_separation: 2,
            use_job_scheduling_classes: false,
        }
    }

    #[test]
    fn changed_base_resets_quantum_and_decrement_after_unboosted_transition() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("gui.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        pm.threads.get_mut(&tid).unwrap().quantum = 3;
        pm.threads.get_mut(&tid).unwrap().priority_decrement = 2;
        assert!(pm.publish_process_kernel_object(pid, 0x1000));
        pm.set_priority_class_for_kernel_process_object(0x1000, PROCESS_PRIORITY_CLASS_HIGH).unwrap();

        let plan = pm.prepare_process_priority_by_class_for_kernel_object(0x1000, 0, policy()).unwrap();
        let next = plan.thread_effects()[0].next();
        assert_eq!((next.base_priority, next.priority, next.quantum_reset), (13, 13, 24));
        assert_eq!((next.quantum, next.priority_decrement, next.saturation), (24, 0, 0));
        pm.commit_process_priority_by_class(plan).unwrap();
        assert_eq!(pm.thread_scheduling_state(tid).unwrap(), next);
    }

    #[test]
    fn saturation_in_same_priority_range_skips_priority_and_quantum_reset_only() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("gui.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        let thread = pm.threads.get_mut(&tid).unwrap();
        thread.saturation = 1;
        thread.quantum = 3;
        thread.priority_decrement = 2;
        assert!(pm.publish_process_kernel_object(pid, 0x1000));
        pm.set_priority_class_for_kernel_process_object(0x1000, PROCESS_PRIORITY_CLASS_HIGH).unwrap();

        let plan = pm.prepare_process_priority_by_class_for_kernel_object(0x1000, 0, policy()).unwrap();
        let next = plan.thread_effects()[0].next();
        assert_eq!((next.base_priority, next.priority, next.quantum_reset), (8, 8, 24));
        assert_eq!((next.quantum, next.priority_decrement, next.saturation), (3, 2, 1));
        pm.commit_process_priority_by_class(plan).unwrap();
        assert_eq!(pm.thread_scheduling_state(tid).unwrap(), next);
    }

    #[test]
    fn crossing_into_realtime_applies_positive_saturation_to_realtime_ceiling() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("gui.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        let thread = pm.threads.get_mut(&tid).unwrap();
        thread.saturation = 1;
        thread.quantum = 3;
        thread.priority_decrement = 2;
        assert!(pm.publish_process_kernel_object(pid, 0x1000));
        pm.set_priority_class_for_kernel_process_object(0x1000, PROCESS_PRIORITY_CLASS_REALTIME).unwrap();

        let plan = pm.prepare_process_priority_by_class_for_kernel_object(0x1000, 0, policy()).unwrap();
        let next = plan.thread_effects()[0].next();
        assert_eq!((next.base_priority, next.priority, next.quantum_reset), (HIGH_PRIORITY, HIGH_PRIORITY, 24));
        assert_eq!((next.quantum, next.priority_decrement, next.saturation), (24, 0, 1));
        pm.commit_process_priority_by_class(plan).unwrap();
        assert_eq!(pm.thread_scheduling_state(tid).unwrap(), next);
    }

    #[test]
    fn captured_quantum_and_saturation_changes_refuse_stale_commit() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("gui.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        assert!(pm.publish_process_kernel_object(pid, 0x1000));
        pm.set_priority_class_for_kernel_process_object(0x1000, PROCESS_PRIORITY_CLASS_HIGH).unwrap();
        let plan = pm.prepare_process_priority_by_class_for_kernel_object(0x1000, 0, policy()).unwrap();
        pm.threads.get_mut(&tid).unwrap().saturation = -1;
        let before = pm.thread_scheduling_state(tid).unwrap();
        let process_before = pm.process_scheduling_state_for_kernel_object(0x1000).unwrap();
        assert_eq!(pm.commit_process_priority_by_class(plan), Err(STATUS_INVALID_PARAMETER));
        assert_eq!(pm.thread_scheduling_state(tid).unwrap(), before);
        assert_eq!(pm.process_scheduling_state_for_kernel_object(0x1000).unwrap(), process_before);
    }

    /// Change the class of a process with one thread and return both new states.
    fn with_class(pm: &mut ProcessManager, pid: ProcessId, class: u8, mode: u32) -> (i32, bool) {
        let plan = pm.prepare_process_priority_class(pid, class, mode, policy()).unwrap();
        pm.commit_process_priority_by_class(plan).unwrap();
        let process = pm.process(pid).unwrap();
        assert_eq!(process.priority_class(), class);
        (process.base_priority(), process.foreground())
    }

    #[test]
    fn a_class_moves_the_process_and_its_threads_and_only_low_classes_pass_to_a_child() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("tool.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        assert_eq!(with_class(&mut pm, pid, PROCESS_PRIORITY_CLASS_HIGH, 0), (13, true));
        assert_eq!(pm.thread_scheduling_state(tid).unwrap().priority, 13);
        let child = pm.create_process("child.exe", Some(pid), None);
        let child = pm.process(child).unwrap();
        assert_eq!((child.base_priority(), child.foreground()), (8, false));
        assert_eq!(with_class(&mut pm, pid, PROCESS_PRIORITY_CLASS_IDLE, 1), (4, false));
        let child = pm.create_process("child.exe", Some(pid), None);
        assert_eq!(pm.process(child).unwrap().base_priority(), 4);
        assert_eq!(
            pm.prepare_process_priority_class(pid, 7, 0, policy()).err(),
            Some(STATUS_INVALID_PARAMETER)
        );
    }

    #[test]
    fn a_base_priority_moves_the_threads_and_leaves_class_and_quantum() {
        let mut pm = ProcessManager::new();
        let pid = pm.create_process("smss.exe", None, None);
        let tid = pm.create_thread(pid, 0, 0, false).unwrap();
        let plan = pm.prepare_process_base_priority(pid, 11, false).unwrap();
        assert_eq!(plan.thread_effects()[0].next().priority, 11);
        pm.commit_process_priority_by_class(plan).unwrap();
        let process = pm.process(pid).unwrap();
        assert_eq!((process.base_priority(), process.priority_class()),
            (11, crate::PROCESS_PRIORITY_CLASS_NORMAL));
        assert_eq!(pm.thread_scheduling_state(tid).unwrap().base_priority, 11);
        for refused in [0, 32] {
            assert_eq!(pm.prepare_process_base_priority(pid, refused, false).err(),
                Some(STATUS_INVALID_PARAMETER));
        }
    }
}
