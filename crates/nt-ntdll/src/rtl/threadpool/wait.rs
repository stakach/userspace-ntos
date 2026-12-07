//! Wait objects and the wait-queue buckets (`TpAllocWait`, `TpSetWait`), after Wine's
//! `waitqueue`: each bucket thread waits with `NtWaitForMultipleObjects` on up to
//! [`MAXIMUM_WAITQUEUE_OBJECTS`] handles plus its update event, and a wait fires once per
//! `TpSetWait`, with `WAIT_OBJECT_0` when its handle was signaled or `WAIT_TIMEOUT` when its
//! system-clock due time passed first.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use super::WORKER_TIMEOUT_MS;
use super::{Detail, Host, Kind, Object, Threadpool, STATUS_INVALID_PARAMETER, STATUS_TIMEOUT};

/// `MAXIMUM_WAIT_OBJECTS - 1`: one slot of each bucket's wait is its update event.
pub const MAXIMUM_WAITQUEUE_OBJECTS: usize = 63;
pub const WAIT_OBJECT_0: u32 = 0;
pub const WAIT_TIMEOUT: u32 = 0x102;

/// Wine's `MAXLONGLONG`: no due time.
const NEVER: u64 = i64::MAX as u64;

#[derive(Debug)]
struct Bucket {
    objcount: usize,
    /// Waits with no handle set, or that already fired.
    reserved: Vec<usize>,
    /// Waits with a handle, in `TpSetWait` order.
    waiting: Vec<usize>,
    update_event: usize,
}

impl Bucket {
    /// A wait that fired or timed out stops waiting until the next `TpSetWait`.
    fn park(&mut self, object: usize) {
        self.waiting.retain(|&waiting| waiting != object);
        self.reserved.push(object);
    }
}

#[derive(Debug, Default)]
pub(super) struct WaitQueue {
    /// Buckets by id, in creation order (new waits fill the first with room).
    buckets: BTreeMap<usize, Bucket>,
    last_id: usize,
}

impl WaitQueue {
    pub(super) const fn new() -> Self {
        Self {
            buckets: BTreeMap::new(),
            last_id: 0,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct WaitState {
    /// Queued submissions that came from a signal rather than a timeout.
    pub(super) signaled: u32,
    /// The bucket id, or 0 once the wait left its queue.
    bucket: usize,
    pending: bool,
    timeout: u64,
    handle: usize,
    /// Our duplicate of `handle`, so the caller may close its own after `TpSetWait`.
    pub(super) duplicate: usize,
    /// Bumped when the handle changes; a signal from an older wait round is stale.
    serial: u32,
}

impl WaitState {
    /// The next callback's result (`tp_object_execute`).
    pub(super) fn take_result(&mut self) -> u32 {
        if self.signaled == 0 {
            return WAIT_TIMEOUT;
        }
        self.signaled -= 1;
        WAIT_OBJECT_0
    }
}

/// One round of a bucket thread: the handles and NT timeout to pass to
/// `NtWaitForMultipleObjects`, then back to [`Threadpool::complete_wait`].
#[derive(Debug, Default)]
pub struct WaitPlan {
    pub bucket: usize,
    /// The waits' handles, then the bucket's update event.
    pub handles: Vec<usize>,
    /// `None` waits forever; positive is an absolute and negative a relative NT time.
    pub timeout: Option<i64>,
    /// Each waited object with its serial; each holds a reference until the round ends.
    objects: Vec<(usize, u32)>,
    /// The bucket is empty and waits only for new work or its idle timeout.
    idle: bool,
}

fn wait(objects: &mut BTreeMap<usize, Object>, object: usize) -> &mut WaitState {
    match &mut objects.get_mut(&object).unwrap().detail {
        Detail::Wait(state) => state,
        _ => unreachable!("wait queue holds a non-wait object"),
    }
}

impl Threadpool {
    /// `tp_waitqueue_lock`: join the first bucket with room, or start a new bucket thread.
    pub(super) fn wait_queue_lock(
        &mut self,
        object: usize,
        host: &mut impl Host,
    ) -> Result<WaitState, u32> {
        let queue = &mut self.waits;
        let id = match queue
            .buckets
            .iter_mut()
            .find(|(_, bucket)| bucket.objcount < MAXIMUM_WAITQUEUE_OBJECTS)
        {
            Some((&id, bucket)) => {
                bucket.objcount += 1;
                bucket.reserved.push(object);
                id
            }
            None => {
                let id = queue.last_id + 1;
                let update_event = host.start_wait_bucket(id)?;
                queue.last_id = id;
                queue.buckets.insert(
                    id,
                    Bucket {
                        objcount: 1,
                        reserved: alloc::vec![object],
                        waiting: Vec::new(),
                        update_event,
                    },
                );
                id
            }
        };
        Ok(WaitState {
            bucket: id,
            ..WaitState::default()
        })
    }

    /// `tp_waitqueue_unlock`: leave the bucket and wake its thread.
    pub(super) fn wait_queue_unlock(&mut self, object: usize, host: &mut impl Host) {
        let state = wait(&mut self.objects, object);
        let id = core::mem::take(&mut state.bucket);
        if id == 0 {
            return;
        }
        let bucket = self.waits.buckets.get_mut(&id).unwrap();
        bucket.reserved.retain(|&other| other != object);
        bucket.waiting.retain(|&other| other != object);
        bucket.objcount -= 1;
        host.set_event(bucket.update_event);
    }

    /// `TpSetWait`: wait for `handle` (0 stops waiting) until `timeout`, an NT due time (`None`
    /// waits forever).
    pub fn set_wait(
        &mut self,
        object: usize,
        handle: usize,
        timeout: Option<i64>,
        host: &mut impl Host,
    ) -> Result<(), u32> {
        if self
            .objects
            .get(&object)
            .is_none_or(|state| state.kind != Kind::Wait || state.shutdown)
        {
            return Err(STATUS_INVALID_PARAMETER);
        }
        let state = wait(&mut self.objects, object);
        let same_handle = state.handle == handle;
        if state.duplicate != 0 {
            host.close_handle(core::mem::take(&mut state.duplicate));
        }
        if handle != 0 {
            state.duplicate = host.duplicate_handle(handle).unwrap_or(0);
        }
        state.handle = handle;
        if handle == 0 && !state.pending {
            return Ok(());
        }
        let due = match timeout {
            Some(due) if handle != 0 && due < 0 => host.system_time() + due.unsigned_abs(),
            Some(due) if handle != 0 => due as u64,
            _ => NEVER,
        };
        let state = wait(&mut self.objects, object);
        let bucket = self.waits.buckets.get_mut(&state.bucket).unwrap();
        bucket.waiting.retain(|&other| other != object);
        bucket.reserved.retain(|&other| other != object);
        if handle != 0 {
            bucket.waiting.push(object);
            state.pending = true;
            state.timeout = due;
        } else {
            bucket.reserved.push(object);
            state.pending = false;
        }
        if !same_handle {
            state.serial = state.serial.wrapping_add(1);
        }
        host.set_event(bucket.update_event);
        Ok(())
    }

    /// Begin a bucket-thread round: submit every wait whose due time passed as
    /// `WAIT_TIMEOUT`, and plan the wait on the rest.
    pub fn prepare_wait(&mut self, bucket: usize, host: &mut impl Host) -> WaitPlan {
        let now = host.system_time();
        let waiting = self.waits.buckets[&bucket].waiting.clone();
        let mut plan = WaitPlan {
            bucket,
            ..WaitPlan::default()
        };
        let mut due = NEVER;
        for object in waiting {
            let state = wait(&mut self.objects, object);
            if state.timeout <= now {
                state.pending = false;
                self.waits.buckets.get_mut(&bucket).unwrap().park(object);
                self.submit(object, false, host);
            } else {
                due = due.min(state.timeout);
                let handle = if state.duplicate != 0 {
                    state.duplicate
                } else {
                    state.handle
                };
                plan.handles.push(handle);
                plan.objects.push((object, state.serial));
                self.objects.get_mut(&object).unwrap().refcount += 1;
            }
        }
        let bucket = &self.waits.buckets[&bucket];
        plan.handles.push(bucket.update_event);
        if bucket.objcount == 0 {
            plan.idle = true;
            plan.timeout = Some(-i64::from(WORKER_TIMEOUT_MS) * 10_000);
        } else if due != NEVER {
            plan.timeout = Some(due as i64);
        }
        plan
    }

    /// End a bucket-thread round with `status` from `NtWaitForMultipleObjects`: a signaled
    /// wait that is still current fires as `WAIT_OBJECT_0`. Returns the update event to close
    /// when the idle bucket timed out and its thread exits.
    pub fn complete_wait(
        &mut self,
        plan: WaitPlan,
        status: u32,
        host: &mut impl Host,
    ) -> Option<usize> {
        if plan.idle {
            let bucket = &self.waits.buckets[&plan.bucket];
            if status == STATUS_TIMEOUT && bucket.objcount == 0 {
                return self
                    .waits
                    .buckets
                    .remove(&plan.bucket)
                    .map(|bucket| bucket.update_event);
            }
            return None;
        }
        if let Some(&(object, serial)) = plan.objects.get(status as usize) {
            let state = wait(&mut self.objects, object);
            if state.bucket == plan.bucket && state.serial == serial {
                state.pending = false;
                self.waits
                    .buckets
                    .get_mut(&plan.bucket)
                    .unwrap()
                    .park(object);
                self.submit(object, true, host);
            }
        }
        for (object, _) in plan.objects {
            self.release_ref(object, host);
        }
        None
    }
}
