//! One hosted caller whose Reply is parked while its page or its flush is served.
//!
//! The Reply is answered or cancelled exactly once, and its slot is retired before the owner
//! lets go of the row.

use super::*;
use nt_user_host::provider_logical_caller::ProviderLogicalCaller;
use spawn_hosts::shared_ingress::owner::runtime;

const RESOURCES: u32 = 0xc000_009a;
const INVALID: u32 = nt_fs::STATUS_INVALID_HANDLE;

pub(crate) enum Answer {
    /// Resume the faulting instruction.
    Fault,
    Status(u32),
    /// Issue the service again.
    Reissue(nt_syscall_abi::SyscallRetryReply),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Parked,
    AnswerEntered,
    AnswerSent,
    Cancel,
    Retype,
    Done,
}

pub(crate) struct ParkedCaller {
    caller: ProviderLogicalCaller,
    reply: u64,
    phase: Phase,
}

impl ParkedCaller {
    /// The current caller and the Reply it waits on. Store the row before committing the park.
    pub(crate) unsafe fn prepare(
        handler: &ExecNtHandler,
    ) -> Result<(Self, root_reply_park::RootReplyPark), u32> {
        let tid = handler.current_tid;
        let tcb = handler.hosted_thread_tcb(tid).ok_or(INVALID)?;
        let caller = handler
            .capture_provider_logical_caller(handler.pi, tid, handler.current_badge, tcb)
            .ok_or(INVALID)?;
        let park = root_reply_park::RootReplyPark::prepare().ok_or(RESOURCES)?;
        let reply = REPLY_MAIN_SLOT.load(Ordering::Relaxed);
        Ok((Self { caller, reply, phase: Phase::Parked }, park))
    }

    pub(crate) fn caller(&self) -> ProviderLogicalCaller {
        self.caller
    }

    pub(crate) fn tid(&self) -> u64 {
        self.caller.thread().thread_id() as u64
    }

    pub(crate) fn is_parked(&self) -> bool {
        self.phase == Phase::Parked
    }

    /// Whether nobody can receive an answer any more.
    pub(crate) fn is_gone(&self, handler: &ExecNtHandler) -> bool {
        // SAFETY: only the root service thread owns parked Replies.
        let cancelled = unsafe { runtime::hosted_reply_cancelled(self.reply) };
        cancelled
            || handler
                .pm
                .thread(self.caller.thread().thread_id())
                .is_some_and(|thread| thread.state == nt_process::ThreadState::Terminated)
            || handler
                .pm
                .process(self.caller.process().pid)
                .is_some_and(|process| process.state == nt_process::ProcessState::Terminated)
            || !handler.validate_provider_logical_caller(self.caller)
    }

    /// Whether the Reply can be sent now. A `true` must be followed by [`Self::answer`].
    pub(crate) unsafe fn enter_answer(&mut self) -> bool {
        if self.phase != Phase::Parked || parked_reply::validate_saved(self.reply).is_err() {
            return false;
        }
        self.phase = Phase::AnswerEntered;
        true
    }

    pub(crate) unsafe fn answer(&mut self, answer: Answer) {
        debug_assert!(self.phase == Phase::AnswerEntered);
        let sent = match answer {
            Answer::Fault => client_reply_on(self.reply, 0, 0, 0, 0, 0),
            Answer::Status(status) => reply_parked_syscall(self.reply, u64::from(status)),
            Answer::Reissue(retry) => reply_parked_syscall_retry(self.reply, &retry),
        };
        if sent {
            self.phase = Phase::AnswerSent;
        }
    }

    pub(crate) fn cancel(&mut self) {
        if self.phase == Phase::Parked {
            self.phase = Phase::Cancel;
        }
    }

    /// Finish an answered or cancelled Reply. Returns true once the row can go.
    pub(crate) unsafe fn settle(&mut self, handler: &mut ExecNtHandler) -> bool {
        loop {
            self.phase = match self.phase {
                Phase::Parked => return false,
                Phase::AnswerEntered => match runtime::finish_acknowledged_hosted_reply(self.reply) {
                    Ok(true) => Phase::AnswerSent,
                    _ if self.is_gone(handler) => Phase::Cancel,
                    _ => return false,
                },
                Phase::AnswerSent => {
                    if parked_reply::retire_sent(self.reply).is_err() {
                        return false;
                    }
                    thread_wait_state_clear_badge_ready(handler, self.caller.badge());
                    Phase::Done
                }
                Phase::Cancel => {
                    let cancelled = if runtime::owns_hosted_reply(self.reply) {
                        runtime::hosted_reply_cancelled(self.reply)
                            || runtime::stop_and_cancel_hosted(self.reply).is_ok()
                    } else {
                        parked_reply::revoke(self.reply).is_ok()
                    };
                    if !cancelled {
                        return false;
                    }
                    Phase::Retype
                }
                Phase::Retype => {
                    if parked_reply::retype(self.reply).is_err() {
                        return false;
                    }
                    Phase::Done
                }
                Phase::Done => return true,
            };
        }
    }
}
