//! The registered waits of a process.
//!
//! One `NtWaitForMultipleObjects` takes 64 handles, so a wait thread serves the waits of one group
//! and its own wake event. Only that thread ends the waiting state of a wait: what its system call
//! took from an object is never lost to another thread.

use crate::{
    slots::{Full, SlotTable},
    CompletionMode, STATUS_INVALID_HANDLE, STATUS_PENDING, STATUS_SUCCESS,
};
use nt_rtl_work_item::WorkItemFlags;

pub const STATUS_USER_APC: u32 = 0x0000_00C0;
pub const STATUS_TIMEOUT: u32 = 0x0000_0102;

const WAIT_KIND: u8 = 3;
/// `MAXIMUM_WAIT_OBJECTS`, the wake event of the thread among them.
const WAIT_OBJECTS: usize = 64;
/// The registered waits of one thread.
pub const GROUP_SIZE: usize = WAIT_OBJECTS - 1;

/// How often a callback is offered to the worker threads before the wait gives up.
const DISPATCH_ATTEMPTS: u8 = 3;

const WAIT_WORK_FLAGS: u32 = WorkItemFlags::EXECUTE_IN_IO_THREAD.bits()
    | WorkItemFlags::EXECUTE_LONG_FUNCTION.bits()
    | WorkItemFlags::EXECUTE_IN_PERSISTENT_THREAD.bits();

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitSpec {
    pub object: u64,
    pub callback: u64,
    pub context: u64,
    /// `u32::MAX` waits without a limit.
    pub timeout_ms: u32,
    pub flags: WorkItemFlags,
    /// The token that the callback impersonates, or 0. The wait owns it.
    pub token: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    /// `RtlRegisterWait` still checks the object.
    Reserved,
    Waiting,
    /// The callback has to be queued.
    Due {
        timed_out: bool,
    },
    Callback {
        timed_out: bool,
    },
    /// No callback comes any more. The program still has to deregister the wait.
    Ended,
}

pub struct Wait {
    spec: WaitSpec,
    state: State,
    deadline_ms: u64,
    failures: u8,
    /// The program has deregistered the wait, and wants this event signalled.
    deregistered: Option<Option<u64>>,
}

impl Wait {
    fn rearm(&mut self, now_ms: u64) {
        self.state = State::Waiting;
        self.failures = 0;
        self.deadline_ms = now_ms.saturating_add(self.spec.timeout_ms.into());
    }

    fn remaining(&self, now_ms: u64) -> Option<u32> {
        (self.spec.timeout_ms != u32::MAX)
            .then(|| u32::try_from(self.deadline_ms.saturating_sub(now_ms)).unwrap_or(u32::MAX))
    }
}

/// What is left to do for a wait that is gone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cleanup {
    pub close_token: u64,
    pub signal_event: Option<u64>,
}

/// A callback that a worker thread has to run. [`RegisteredWaits::callback_finished`] follows, or
/// [`RegisteredWaits::dispatch_failed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Dispatch {
    pub wait: u64,
    pub callback: u64,
    pub context: u64,
    pub timed_out: bool,
    pub flags: WorkItemFlags,
    pub token: u64,
}

/// What a wait thread does before it waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    Dispatch(Dispatch),
    Cleanup(Cleanup),
}

/// What a wait thread learned about one of its waits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Object,
    Timeout,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Deregistration {
    pub status: u32,
    /// The wait is gone. Otherwise its wait thread has to wake.
    pub cleanup: Option<Cleanup>,
}

pub struct RegisteredWaits {
    table: SlotTable<Wait>,
}

impl Default for RegisteredWaits {
    fn default() -> Self {
        Self::new()
    }
}

impl RegisteredWaits {
    pub const fn new() -> Self {
        Self {
            table: SlotTable::new(WAIT_KIND),
        }
    }

    /// The table that [`Self::reserve`] needs room in.
    pub fn table(&mut self) -> &mut SlotTable<Wait> {
        &mut self.table
    }

    /// Make a wait that nobody waits for yet. Returns its token and the group of its thread.
    pub fn reserve(&mut self, spec: WaitSpec) -> Result<(u64, usize), Full> {
        let mut group = 0;
        let token = self.table.insert_with(|index| {
            group = index / GROUP_SIZE;
            Wait {
                spec,
                state: State::Reserved,
                deadline_ms: 0,
                failures: 0,
                deregistered: None,
            }
        })?;
        Ok((token, group))
    }

    /// Start to wait, or begin with a callback if the object was `signalled`.
    pub fn publish(&mut self, token: u64, now_ms: u64, signalled: bool) {
        if let Some(wait) = self.table.get_mut(token) {
            wait.rearm(now_ms);
            if signalled {
                wait.state = State::Due { timed_out: false };
            }
        }
    }

    /// Give up a reserved wait. The caller closes the token.
    pub fn withdraw(&mut self, token: u64) {
        self.table.remove(token);
    }

    /// Whether the wait can be deregistered without waiting for another thread. `None` for a wait
    /// that is not registered.
    pub fn is_ended(&self, token: u64) -> Option<bool> {
        let wait = self.table.get(token)?;
        (wait.deregistered.is_none() && wait.state != State::Reserved)
            .then_some(wait.state == State::Ended)
    }

    /// Whether the wait is gone, and its token names nothing.
    pub fn is_gone(&self, token: u64) -> bool {
        self.table.get(token).is_none()
    }

    pub fn deregister(&mut self, token: u64, mode: CompletionMode) -> Result<Deregistration, u32> {
        let ended = self.is_ended(token).ok_or(STATUS_INVALID_HANDLE)?;
        let wait = self.table.get_mut(token).ok_or(STATUS_INVALID_HANDLE)?;
        wait.deregistered = Some(mode.event());
        let in_callback = matches!(wait.state, State::Due { .. } | State::Callback { .. });
        let status = match mode {
            CompletionMode::Async | CompletionMode::Event(_) if in_callback => STATUS_PENDING,
            _ => STATUS_SUCCESS,
        };
        Ok(Deregistration {
            status,
            cleanup: if ended { self.end(token) } else { None },
        })
    }

    /// Remove a deregistered wait, or keep one that the program still has to deregister.
    fn end(&mut self, token: u64) -> Option<Cleanup> {
        let wait = self.table.get_mut(token)?;
        wait.state = State::Ended;
        let signal_event = wait.deregistered?;
        let close_token = wait.spec.token;
        self.table.remove(token);
        Some(Cleanup {
            close_token,
            signal_event,
        })
    }

    fn group(&self, group: usize) -> impl Iterator<Item = (u64, &Wait)> {
        self.table.range(group * GROUP_SIZE, GROUP_SIZE)
    }

    /// The next work of the group's thread, until there is none.
    pub fn next_work(&mut self, group: usize) -> Option<Work> {
        let (token, state) = self
            .group(group)
            .find(|(_, wait)| match wait.state {
                State::Waiting => wait.deregistered.is_some(),
                State::Due { .. } => true,
                _ => false,
            })
            .map(|(token, wait)| (token, wait.state))?;
        let State::Due { timed_out } = state else {
            return self.end(token).map(Work::Cleanup);
        };
        let wait = self.table.get_mut(token)?;
        wait.state = State::Callback { timed_out };
        let WaitSpec {
            callback,
            context,
            token: impersonated,
            flags,
            ..
        } = wait.spec;
        Some(Work::Dispatch(Dispatch {
            wait: token,
            callback,
            context,
            timed_out,
            flags: WorkItemFlags::from_bits_retain(flags.bits() & WAIT_WORK_FLAGS),
            token: impersonated,
        }))
    }

    /// The objects of the group after the `wake_event` of its thread.
    pub fn wait_set(&self, group: usize, wake_event: u64, now_ms: u64) -> WaitSet {
        let mut set = WaitSet {
            handles: [wake_event; WAIT_OBJECTS],
            tokens: [0; WAIT_OBJECTS],
            len: 1,
            alertable: false,
            timeout_ms: None,
        };
        for (token, wait) in self.group(group) {
            if wait.state != State::Waiting {
                continue;
            }
            set.handles[set.len] = wait.spec.object;
            set.tokens[set.len] = token;
            set.len += 1;
            set.alertable |= wait
                .spec
                .flags
                .contains(WorkItemFlags::EXECUTE_IN_IO_THREAD);
            set.timeout_ms = earlier(set.timeout_ms, wait.remaining(now_ms));
        }
        set
    }

    /// Take over what the group's thread learned. Returns false if the wait does not wait.
    pub fn observe(&mut self, token: u64, outcome: Outcome) -> bool {
        let Some(wait) = self
            .table
            .get_mut(token)
            .filter(|wait| wait.state == State::Waiting)
        else {
            return false;
        };
        // `next_work` ends a deregistered wait, whatever its object does.
        if wait.deregistered.is_none() {
            wait.state = match outcome {
                Outcome::Object => State::Due { timed_out: false },
                Outcome::Timeout => State::Due { timed_out: true },
                Outcome::Failed => State::Ended,
            };
        }
        true
    }

    /// Time out the waits of the group that are over their limit.
    pub fn expire(&mut self, group: usize, now_ms: u64) {
        loop {
            let expired = self.group(group).find(|(_, wait)| {
                wait.state == State::Waiting
                    && wait.deregistered.is_none()
                    && wait.remaining(now_ms) == Some(0)
            });
            let Some((token, _)) = expired else {
                return;
            };
            self.observe(token, Outcome::Timeout);
        }
    }

    /// A callback has returned. Its wait starts again, unless it ends.
    pub fn callback_finished(&mut self, token: u64, now_ms: u64) -> Option<Cleanup> {
        let wait = self.table.get_mut(token)?;
        if wait.deregistered.is_some() || wait.spec.flags.contains(WorkItemFlags::EXECUTE_ONLY_ONCE)
        {
            return self.end(token);
        }
        wait.rearm(now_ms);
        None
    }

    /// A callback could not be queued. Returns whether to try again a little later.
    pub fn dispatch_failed(&mut self, token: u64) -> (bool, Option<Cleanup>) {
        let Some(wait) = self.table.get_mut(token) else {
            return (false, None);
        };
        let State::Callback { timed_out } = wait.state else {
            return (false, None);
        };
        wait.failures += 1;
        if wait.failures == DISPATCH_ATTEMPTS {
            return (false, self.end(token));
        }
        wait.state = State::Due { timed_out };
        (true, None)
    }

    /// The group whose thread serves the wait.
    pub fn group_of(&self, token: u64) -> usize {
        self.table
            .index(token)
            .map_or(0, |index| index / GROUP_SIZE)
    }
}

/// The shorter of two timeouts, where `None` has no limit.
pub fn earlier(left: Option<u32>, right: Option<u32>) -> Option<u32> {
    left.into_iter().chain(right).min()
}

/// One system call of a wait thread.
pub struct WaitSet {
    handles: [u64; WAIT_OBJECTS],
    tokens: [u64; WAIT_OBJECTS],
    len: usize,
    pub alertable: bool,
    pub timeout_ms: Option<u32>,
}

/// What the system call returned.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitResult {
    Wake,
    Object(u64),
    Timeout,
    UserApc,
    Failed(u32),
}

impl WaitSet {
    pub fn handles(&self) -> &[u64] {
        &self.handles[..self.len]
    }

    /// The registered waits and their objects.
    pub fn waits(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.tokens[1..self.len]
            .iter()
            .copied()
            .zip(self.handles[1..self.len].iter().copied())
    }

    pub fn result(&self, status: u32) -> WaitResult {
        match status {
            0 => WaitResult::Wake,
            STATUS_TIMEOUT => WaitResult::Timeout,
            STATUS_USER_APC => WaitResult::UserApc,
            index if (index as usize) < self.len => WaitResult::Object(self.tokens[index as usize]),
            _ => WaitResult::Failed(status),
        }
    }
}
