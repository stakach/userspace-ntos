//! The processes and threads that `SystemProcessInformation` lists.
//!
//! NT walks `PsActiveProcessHead` from `PsIdleProcess`. A process whose last thread has ended is
//! not listed, however long a handle keeps its object; an ended thread has left its process. A
//! prepared thread that never started is not a thread of NT yet.

use alloc::vec::Vec;

use crate::{
    slot_to_handle, Handle, HandleFlags, HandleObject, IdleProcess, NtProcess, NtThread, ProcessId, ProcessManager, ProcessState, ProcessTimes,
    ThreadId, ThreadState,
};

/// `KTHREAD_STATE`.
const READY: u32 = 1;
const RUNNING: u32 = 2;
const WAITING: u32 = 5;

/// `KWAIT_REASON`. Which object a thread waits for is not recorded with the thread.
const EXECUTIVE: u32 = 0;
const SUSPENDED: u32 = 5;
const USER_REQUEST: u32 = 6;

#[derive(Clone, Copy)]
pub struct ListedProcess<'a> {
    pub process: &'a NtProcess,
    pub times: ProcessTimes,
    pub handle_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedThread {
    pub process_id: ProcessId,
    pub thread_id: ThreadId,
    pub create_time_100ns: i64,
    pub kernel_time_100ns: i64,
    pub user_time_100ns: i64,
    pub start_address: u64,
    pub win32_start_address: u64,
    pub teb_base: u64,
    pub priority: i32,
    pub base_priority: i32,
    /// `KTHREAD_STATE`.
    pub state: u32,
    /// `KWAIT_REASON`.
    pub wait_reason: u32,
}

impl NtThread {
    fn listed(&self) -> Option<ListedThread> {
        let (state, wait_reason) = match self.state {
            ThreadState::Initialized | ThreadState::Terminated => return None,
            ThreadState::Ready => (READY, EXECUTIVE),
            ThreadState::Running => (RUNNING, EXECUTIVE),
            ThreadState::Suspended => (WAITING, SUSPENDED),
            ThreadState::Waiting if self.is_system_thread => (WAITING, EXECUTIVE),
            ThreadState::Waiting => (WAITING, USER_REQUEST),
        };
        Some(ListedThread {
            process_id: self.process_id,
            thread_id: self.thread_id,
            create_time_100ns: self.create_time_100ns,
            kernel_time_100ns: self.kernel_time_100ns,
            user_time_100ns: self.user_time_100ns,
            start_address: self.start_address,
            win32_start_address: self.win32_start_address,
            teb_base: self.teb_base,
            priority: self.priority,
            base_priority: self.base_priority,
            state,
            wait_reason,
        })
    }
}

impl IdleProcess {
    /// The idle threads always run, at priority 0. `idle_time` is what each processor spent in its
    /// thread.
    pub fn listed_threads(
        self,
        idle_time: impl Fn(usize) -> i64,
    ) -> impl Iterator<Item = ListedThread> {
        (0..self.thread_count()).map(move |processor| ListedThread {
            process_id: crate::IDLE_PROCESS_ID,
            thread_id: crate::IDLE_THREAD_ID,
            create_time_100ns: 0,
            kernel_time_100ns: idle_time(processor as usize),
            user_time_100ns: 0,
            start_address: 0,
            win32_start_address: 0,
            teb_base: 0,
            priority: 0,
            base_priority: 0,
            state: RUNNING,
            wait_reason: EXECUTIVE,
        })
    }
}

/// `OBJ_PROTECT_CLOSE` and `OBJ_INHERIT`.
const PROTECT_CLOSE: u32 = 0x1;
const INHERIT: u32 = 0x2;

impl HandleFlags {
    /// The `OBJ_*` attributes of the handle.
    pub fn object_attributes(self) -> u32 {
        let protect = if self.protect_from_close { PROTECT_CLOSE } else { 0 };
        let inherit = if self.inherit { INHERIT } else { 0 };
        protect | inherit
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListedHandle {
    pub process_id: ProcessId,
    pub handle: Handle,
    pub object: HandleObject,
    pub granted_access: u32,
    pub attributes: u32,
}

impl ProcessManager {
    /// Every handle of every process, table by table. A process keeps its table until its rundown,
    /// also when it is no longer listed. Kernel handles are in the table of the System process.
    pub fn listed_handles(&self) -> impl Iterator<Item = ListedHandle> + '_ {
        self.processes.values().flat_map(|process| {
            process.handles.iter().enumerate().filter_map(|(slot, entry)| {
                let entry = entry.entry()?;
                Some(ListedHandle {
                    process_id: process.process_id,
                    handle: slot_to_handle(slot),
                    object: entry.object,
                    granted_access: entry.granted_access,
                    attributes: entry.flags.object_attributes(),
                })
            })
        })
    }

    /// `HandleCount` of an object's header. Every open of a registry key makes a Key object of its
    /// own in NT, while handles here can share one key target: a Key has the handle that is asked
    /// about, and its duplicates are not told from other opens.
    pub fn reported_handle_count(&self, object: HandleObject) -> u32 {
        match object {
            HandleObject::RegistryKey(_) => 1,
            _ => self.handle_object_count(object) as u32,
        }
    }

    /// The objects that handles lead to, and those handles, for the kinds of object that `wanted`
    /// selects. An object without a handle is not counted.
    pub fn handle_totals(&self, wanted: impl Fn(HandleObject) -> bool) -> (u32, u32) {
        let mut objects: Vec<_> =
            self.listed_handles().map(|listed| listed.object).filter(|object| wanted(*object)).collect();
        let handles = objects.len() as u32;
        objects.sort_unstable();
        objects.dedup_by(|one, other| one == other && !matches!(one, HandleObject::RegistryKey(_)));
        (objects.len() as u32, handles)
    }

    /// Every listed process but the Idle process, which comes first and is no CID.
    pub fn listed_processes(&self) -> impl Iterator<Item = ListedProcess<'_>> {
        self.processes
            .values()
            .filter(|process| {
                process.state != ProcessState::Terminated
                    || self.listed_threads(process).next().is_some()
            })
            .filter_map(|process| {
                Some(ListedProcess {
                    process,
                    times: self.process_times(process.process_id)?,
                    handle_count: self.handle_count(process.process_id) as u32,
                })
            })
    }

    pub fn listed_threads<'a>(
        &'a self,
        process: &'a NtProcess,
    ) -> impl Iterator<Item = ListedThread> + 'a {
        process
            .threads
            .iter()
            .filter_map(|tid| self.threads.get(tid)?.listed())
    }
}
