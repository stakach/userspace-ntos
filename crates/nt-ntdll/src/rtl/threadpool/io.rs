//! I/O completion objects and the process I/O queue (`TpAllocIoCompletion`,
//! `TpStartAsyncIoOperation`, `TpCancelAsyncIoOperation`, `TpReleaseIoCompletion`), after
//! Wine's `ioqueue`: every object's file is bound to one completion port with the object as
//! the key, one thread removes the packets, and each packet for a started operation becomes
//! one callback.

use alloc::vec::Vec;

use super::STATUS_SUCCESS;
use super::{Detail, Environment, Host, Kind, Threadpool, STATUS_INVALID_PARAMETER};

/// One completion packet an I/O callback receives.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IoCompletion {
    /// The packet's completion value: the operation's `OVERLAPPED`.
    pub overlapped: usize,
    pub status: u32,
    pub information: usize,
}

#[derive(Debug, Default)]
pub(super) struct IoQueue {
    port: usize,
    running: bool,
    objcount: u32,
}

impl IoQueue {
    pub(super) const fn new() -> Self {
        Self {
            port: 0,
            running: false,
            objcount: 0,
        }
    }
}

#[derive(Debug, Default)]
pub(super) struct IoState {
    /// Started operations whose packet has not arrived.
    pub(super) pending: u32,
    /// Cancelled operations whose packet will still arrive and must not run a callback.
    pub(super) skipped: u32,
    /// `TpReleaseIoCompletion` ran while packets were still owed.
    shutting_down: bool,
    /// Counted in the queue's objects.
    queued: bool,
    /// Packets waiting for their callback; the last arrived runs first, as in Wine.
    pub(super) completions: Vec<IoCompletion>,
}

impl Threadpool {
    /// `TpAllocIoCompletion`: bind `file` to the queue's port with the object as the key.
    #[allow(clippy::too_many_arguments)]
    pub fn create_io<H: Host>(
        &mut self,
        object: usize,
        file: usize,
        callback: usize,
        userdata: usize,
        environment: &Environment,
        host: &mut H,
    ) -> Result<(), u32> {
        let attach = |tp: &mut Self, host: &mut H| {
            tp.io_queue_lock(object, file, host).map(|()| {
                Detail::Io(IoState {
                    queued: true,
                    ..IoState::default()
                })
            })
        };
        self.create_object(
            object,
            Kind::Io,
            callback,
            userdata,
            environment,
            host,
            attach,
        )
    }

    /// `tp_ioqueue_lock`: create the port and start its thread on first use.
    fn io_queue_lock(
        &mut self,
        object: usize,
        file: usize,
        host: &mut impl Host,
    ) -> Result<(), u32> {
        let queue = &mut self.io;
        if queue.port == 0 {
            queue.port = host.create_io_port()?;
        }
        if !queue.running {
            let status = host.start_io_queue();
            if status != STATUS_SUCCESS {
                return Err(status);
            }
            queue.running = true;
        }
        let status = host.bind_io_completion(file, queue.port, object);
        if status != STATUS_SUCCESS {
            return Err(status);
        }
        if queue.objcount == 0 {
            host.wake_io_queue();
        }
        queue.objcount += 1;
        Ok(())
    }

    /// `tp_ioqueue_unlock`: the last object wakes the queue thread so it may go idle.
    pub(super) fn io_queue_unlock(&mut self, object: usize, host: &mut impl Host) {
        if self.leave_io_queue(object) {
            host.post_io_wakeup(self.io.port);
        }
    }

    /// Whether the queue just lost its last object.
    fn leave_io_queue(&mut self, object: usize) -> bool {
        let Some(state) = self.io_state(object) else {
            return false;
        };
        if !core::mem::take(&mut state.queued) {
            return false;
        }
        self.io.objcount -= 1;
        self.io.objcount == 0
    }

    fn io_state(&mut self, object: usize) -> Option<&mut IoState> {
        match &mut self.objects.get_mut(&object)?.detail {
            Detail::Io(state) => Some(state),
            _ => None,
        }
    }

    /// A live I/O object the caller has not released.
    fn live_io(&mut self, object: usize) -> Result<&mut IoState, u32> {
        if self.objects.get(&object).is_none_or(|state| state.shutdown) {
            return Err(STATUS_INVALID_PARAMETER);
        }
        self.io_state(object)
            .filter(|state| !state.shutting_down)
            .ok_or(STATUS_INVALID_PARAMETER)
    }

    /// `TpStartAsyncIoOperation`: one more packet is owed before waits finish.
    pub fn start_async_io(&mut self, object: usize) -> Result<(), u32> {
        self.live_io(object)?.pending += 1;
        Ok(())
    }

    /// `TpCancelAsyncIoOperation`: a started operation failed and will post no packet.
    pub fn cancel_async_io(&mut self, object: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self.live_io(object)?;
        if state.pending == 0 {
            return Err(STATUS_INVALID_PARAMETER);
        }
        state.pending -= 1;
        let object_state = &self.objects[&object];
        if object_state.is_finished(true) || object_state.is_finished(false) {
            host.wake_waiters(object);
        }
        Ok(())
    }

    /// `TpReleaseIoCompletion`: the object goes now, or once its owed packets arrived.
    pub fn release_io(&mut self, object: usize, host: &mut impl Host) -> Result<(), u32> {
        let state = self.live_io(object)?;
        state.shutting_down = true;
        if state.pending == 0 && state.skipped == 0 {
            self.prepare_shutdown(object, host);
            self.objects.get_mut(&object).unwrap().shutdown = true;
            self.release_ref(object, host);
        }
        Ok(())
    }

    /// One packet the I/O-queue thread removed from the port, `key` being its object. A packet
    /// for a started operation queues a callback; one for a cancelled operation is skipped;
    /// a released object goes once nothing more is owed.
    pub fn io_packet(&mut self, key: usize, completion: IoCompletion, host: &mut impl Host) {
        if self.objects.get(&key).is_none_or(|state| state.shutdown) {
            return;
        }
        let Some(state) = self.io_state(key) else {
            return;
        };
        if state.pending != 0 {
            state.pending -= 1;
            state.completions.push(completion);
            self.submit(key, false, host);
        } else if state.shutting_down && state.skipped != 0 {
            state.skipped -= 1;
        }
        let state = self.io_state(key).unwrap();
        if state.shutting_down && state.pending == 0 && state.skipped == 0 {
            // Destroyed from the queue thread: it is already awake, so no wakeup packet.
            self.leave_io_queue(key);
            self.objects.get_mut(&key).unwrap().shutdown = true;
            self.release_ref(key, host);
        }
    }

    /// The process I/O port, once the first I/O object created it.
    pub fn io_port(&self) -> usize {
        self.io.port
    }

    /// Whether the queue thread has no object to serve and may sleep until one arrives.
    pub fn io_queue_idle(&self) -> bool {
        self.io.objcount == 0
    }

    /// Whether the idle queue thread leaves after its idle timeout. A later object starts a
    /// new thread.
    pub fn io_queue_exit(&mut self) -> bool {
        if self.io.objcount != 0 {
            return false;
        }
        self.io.running = false;
        true
    }
}
