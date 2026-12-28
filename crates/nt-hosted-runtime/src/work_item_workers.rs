//! The worker threads that run one driver domain's work items.
//!
//! NT runs `IoQueueWorkItem` and `ExQueueWorkItem` routines on system worker threads, beside the
//! driver's dispatch routines, so a driver may wait anywhere for its own work item. A worker that
//! waits inside a routine must not hold back the next item: another worker takes it.

use alloc::vec::Vec;

/// NT stops adding worker threads to a queue at this number.
pub const WORK_ITEM_WORKER_LIMIT: usize = 16;

/// What a queued item needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkItemWorkerStep {
    /// A worker without an item is, or will be, waiting for one.
    Wake,
    /// Every worker is inside a routine.
    Start,
    /// Every worker is inside a routine and no more may start. One takes the item when it returns.
    Wait,
}

/// How far the end of a domain's workers is.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkItemWorkerStop {
    /// No worker is left.
    Ended,
    /// A worker without an item must be woken, so that it asks again and is told to end.
    Wake,
    /// Every worker that is left runs a routine.
    Wait,
}

struct Worker<T> {
    thread: u64,
    item: Option<T>,
}

/// `T` is what root owes when the routine returns.
pub struct WorkItemWorkers<T> {
    workers: Vec<Worker<T>>,
    stopping: bool,
}

impl<T> Default for WorkItemWorkers<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> WorkItemWorkers<T> {
    pub const fn new() -> Self {
        Self { workers: Vec::new(), stopping: false }
    }

    /// The driver is unloaded. Its items still run; a worker that finds none ends.
    pub fn stop(&mut self) -> WorkItemWorkerStop {
        self.stopping = true;
        if self.workers.is_empty() {
            WorkItemWorkerStop::Ended
        } else if self.workers.iter().any(|worker| worker.item.is_none()) {
            WorkItemWorkerStop::Wake
        } else {
            WorkItemWorkerStop::Wait
        }
    }

    pub fn stopping(&self) -> bool {
        self.stopping
    }

    pub fn step(&self) -> WorkItemWorkerStep {
        if self.workers.iter().any(|worker| worker.item.is_none()) {
            WorkItemWorkerStep::Wake
        } else if self.workers.len() < WORK_ITEM_WORKER_LIMIT {
            WorkItemWorkerStep::Start
        } else {
            WorkItemWorkerStep::Wait
        }
    }

    /// Record a thread before it can run. False when it cannot be recorded.
    pub fn add(&mut self, thread: u64) -> bool {
        if self.workers.len() >= WORK_ITEM_WORKER_LIMIT
            || self.contains(thread)
            || self.workers.try_reserve(1).is_err()
        {
            return false;
        }
        self.workers.push(Worker { thread, item: None });
        true
    }

    pub fn contains(&self, thread: u64) -> bool {
        self.workers.iter().any(|worker| worker.thread == thread)
    }

    /// Give a free worker an item. The item comes back when it cannot take one.
    pub fn begin(&mut self, thread: u64, item: T) -> Result<(), T> {
        match self.workers.iter_mut().find(|worker| worker.thread == thread) {
            Some(worker) if worker.item.is_none() => {
                worker.item = Some(item);
                Ok(())
            }
            _ => Err(item),
        }
    }

    /// The worker's routine returned.
    pub fn finish(&mut self, thread: u64) -> Option<T> {
        self.workers.iter_mut().find(|worker| worker.thread == thread)?.item.take()
    }

    /// Forget the workers that no longer live. True when one of them ended inside a routine.
    pub fn retain_live(&mut self, live: impl Fn(u64) -> bool) -> bool {
        let mut lost = false;
        self.workers.retain(|worker| {
            let keep = live(worker.thread);
            lost |= !keep && worker.item.is_some();
            keep
        });
        lost
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_first_item_starts_a_worker_and_the_next_reuses_it() {
        let mut workers = WorkItemWorkers::new();
        assert_eq!(workers.step(), WorkItemWorkerStep::Start);
        assert!(workers.add(1));
        assert_eq!(workers.step(), WorkItemWorkerStep::Wake);
        assert_eq!(workers.begin(1, 'a'), Ok(()));
        assert_eq!(workers.finish(1), Some('a'));
        assert_eq!(workers.step(), WorkItemWorkerStep::Wake);
    }

    #[test]
    fn a_routine_that_waits_does_not_hold_back_the_next_item() {
        let mut workers = WorkItemWorkers::new();
        assert!(workers.add(1));
        workers.begin(1, ()).unwrap();
        assert_eq!(workers.step(), WorkItemWorkerStep::Start);
        assert!(workers.add(2));
        assert_eq!(workers.begin(2, ()), Ok(()));
        assert_eq!(workers.finish(2), Some(()));
        assert_eq!(workers.step(), WorkItemWorkerStep::Wake);
    }

    #[test]
    fn the_number_of_workers_is_limited() {
        let mut workers = WorkItemWorkers::new();
        for thread in 0..WORK_ITEM_WORKER_LIMIT as u64 {
            assert!(workers.add(thread));
            workers.begin(thread, ()).unwrap();
        }
        assert_eq!(workers.step(), WorkItemWorkerStep::Wait);
        assert!(!workers.add(99));
        workers.finish(3);
        assert_eq!(workers.step(), WorkItemWorkerStep::Wake);
    }

    #[test]
    fn only_a_free_worker_takes_an_item() {
        let mut workers = WorkItemWorkers::new();
        assert_eq!(workers.begin(1, 'a'), Err('a'));
        assert!(workers.add(1));
        assert!(!workers.add(1));
        workers.begin(1, 'a').unwrap();
        assert_eq!(workers.begin(1, 'b'), Err('b'));
        assert_eq!(workers.finish(1), Some('a'));
        assert_eq!(workers.finish(1), None);
    }

    #[test]
    fn a_stop_waits_for_running_routines_and_ends_free_workers() {
        let mut workers = WorkItemWorkers::new();
        assert!(!workers.stopping());
        assert!(workers.add(1) && workers.add(2));
        workers.begin(1, 'a').unwrap();
        assert_eq!(workers.stop(), WorkItemWorkerStop::Wake);
        assert!(workers.stopping());
        workers.retain_live(|thread| thread != 2);
        assert_eq!(workers.stop(), WorkItemWorkerStop::Wait);
        assert_eq!(workers.finish(1), Some('a'));
        assert_eq!(workers.stop(), WorkItemWorkerStop::Wake);
        workers.retain_live(|_| false);
        assert_eq!(workers.stop(), WorkItemWorkerStop::Ended);
    }

    #[test]
    fn a_worker_that_ended_in_a_routine_is_reported() {
        let mut workers = WorkItemWorkers::new();
        assert!(workers.add(1) && workers.add(2));
        workers.begin(2, ()).unwrap();
        assert!(!workers.retain_live(|thread| thread == 2));
        assert!(workers.retain_live(|_| false));
        assert_eq!(workers.step(), WorkItemWorkerStep::Start);
    }
}
