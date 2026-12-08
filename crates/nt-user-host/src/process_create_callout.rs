//! Exact ownership for a provider process-create callout before the initial user loader.

use crate::process_identity::ProcessIdentity;
use crate::provider_logical_caller::ProviderLogicalCaller;
use crate::hosted_return_target::HostedReturnTarget;
use crate::thread_binding::ThreadBinding;

/// A suspended Ps callout runs for the dormant target, while its saved syscall Reply belongs
/// to the creating source. These identities must never be inferred from one another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialThreadReplyOrigin<R: Copy + Eq> {
    source: ThreadBinding<R>,
    target: ThreadBinding<R>,
}

impl<R: Copy + Eq> InitialThreadReplyOrigin<R> {
    pub fn new(source: ThreadBinding<R>, target: ThreadBinding<R>) -> Option<Self> {
        (source.process.is_valid() && target.process.is_valid()
            && source.tid != 0 && target.tid != 0
            && source.tcb > 1 && target.tcb > 1
            && source != target).then_some(Self { source, target })
    }

    pub const fn source(self) -> ThreadBinding<R> { self.source }
    pub const fn target(self) -> ThreadBinding<R> { self.target }

    pub fn request_source_abandonment<C: Copy>(
        self, source: ThreadBinding<R>, reply: &mut HostedReturnTarget<C>,
    ) -> bool {
        if self.source != source { return false; }
        reply.request_abandonment();
        true
    }
}

/// The original source Reply and the target's one-shot initial creation have one owner.
/// Native effects live in the executive; this contract permits only ordered redrive after a
/// proven no-effect refusal and makes uncertain ownership absorbing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialReplyRetryPhase {
    AwaitingPage,
    Cancelling(u32),
    Finishing,
    SuspendedTransfer,
    /// No pending dispatch of the suspended callout's own target thread is retained yet.
    /// Redrive only after the pending owner epoch moves past this value, so each publish or
    /// settle of a GUI copyout row or pending wait re-evaluates once.
    AwaitingOwnDispatch(u64),
    Replying(u32),
    ReplyUncertain,
    Transferred,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitialReplyRetry<R: Copy + Eq> {
    origin: InitialThreadReplyOrigin<R>,
    reply_cap: u64,
    transferred_from_root: bool,
    phase: InitialReplyRetryPhase,
}

impl<R: Copy + Eq> InitialReplyRetry<R> {
    pub fn new(origin: InitialThreadReplyOrigin<R>, reply_cap: u64) -> Option<Self> {
        (reply_cap != 0).then_some(Self {
            origin, reply_cap, transferred_from_root: true,
            phase: InitialReplyRetryPhase::AwaitingPage,
        })
    }

    /// A failed no-effect cleanup owns the original Reply before its next cancellation attempt.
    pub fn new_cancelling(
        origin: InitialThreadReplyOrigin<R>, reply_cap: u64, status: u32,
    ) -> Option<Self> {
        let mut row = Self::new(origin, reply_cap)?;
        row.phase = InitialReplyRetryPhase::Cancelling(status);
        Some(row)
    }

    pub const fn origin(&self) -> InitialThreadReplyOrigin<R> { self.origin }
    pub const fn reply_cap(&self) -> u64 { self.reply_cap }
    pub const fn phase(&self) -> InitialReplyRetryPhase { self.phase }
    /// A retained row still owns a physical source Reply until terminal acknowledgement.
    /// Uncertainty is absorbing and must also prevent a global idle decision.
    pub const fn blocks_terminal_quiescence(&self) -> bool {
        !matches!(self.phase, InitialReplyRetryPhase::Complete)
    }
    pub fn exact(&self, source: ThreadBinding<R>, target: ThreadBinding<R>) -> bool {
        self.origin.source == source && self.origin.target == target
    }
    pub fn can_redrive(&self, source: ThreadBinding<R>, target: ThreadBinding<R>) -> bool {
        self.exact(source, target) && !self.transferred_from_root
            && !matches!(self.phase,
                InitialReplyRetryPhase::ReplyUncertain
                | InitialReplyRetryPhase::Transferred | InitialReplyRetryPhase::Complete)
    }
    pub fn can_redrive_while(
        &self, source: ThreadBinding<R>, target: ThreadBinding<R>, shared_page_busy: bool,
        owner_epoch: u64,
    ) -> bool {
        self.can_redrive(source, target)
            && match self.phase {
                InitialReplyRetryPhase::AwaitingPage => !shared_page_busy,
                InitialReplyRetryPhase::AwaitingOwnDispatch(seen) => owner_epoch != seen,
                _ => true,
            }
    }
    /// The root selector was rotated before this marker can be consumed. It cannot be taken
    /// twice, even if the same source process calls again on a recycled thread identifier.
    pub fn take_root_transfer(&mut self, source: ThreadBinding<R>) -> bool {
        if self.origin.source != source || !self.transferred_from_root { return false; }
        self.transferred_from_root = false;
        true
    }
    pub fn transition(&mut self, next: InitialReplyRetryPhase) -> bool {
        use InitialReplyRetryPhase::*;
        let valid = matches!((self.phase, next),
            (AwaitingPage, AwaitingPage | Cancelling(_) | Finishing | SuspendedTransfer | ReplyUncertain)
            | (Cancelling(_), Cancelling(_) | Replying(_) | ReplyUncertain)
            | (Finishing, Finishing | Replying(_) | ReplyUncertain)
            | (SuspendedTransfer | AwaitingOwnDispatch(_),
                SuspendedTransfer | AwaitingOwnDispatch(_) | Transferred | ReplyUncertain)
            | (Replying(_), Complete | ReplyUncertain)
            | (ReplyUncertain, ReplyUncertain));
        if valid { self.phase = next; }
        valid
    }
}

/// Which retained GUI copyout row a suspended initial-thread callout may take. Only a row whose
/// logical caller is exactly the dormant target thread can carry the source Reply; any other
/// row is irrelevant to this callout and never blocks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialGuiRow {
    Own,
    Foreign,
    /// The target's initial thread has never entered user mode, so it cannot own a callback.
    /// Its row inside one is an invariant break, fenced rather than parked under a token.
    OwnInCallback,
}

/// A pending dispatch (GUI copyout row, Receive, service, provider or LPC wait) belongs to a
/// suspended initial callout only when its logical caller is exactly the dormant target thread.
pub fn initial_target_caller<R: Copy + Eq>(
    origin: InitialThreadReplyOrigin<R>,
    caller: Option<ProviderLogicalCaller>,
) -> bool {
    caller.is_some_and(|caller| caller.names(&origin.target))
}

pub fn initial_gui_row<R: Copy + Eq>(
    origin: InitialThreadReplyOrigin<R>,
    caller: Option<ProviderLogicalCaller>,
    callback_token: Option<u64>,
) -> InitialGuiRow {
    match (initial_target_caller(origin, caller), callback_token) {
        (false, _) => InitialGuiRow::Foreign,
        (true, None) => InitialGuiRow::Own,
        (true, Some(_)) => InitialGuiRow::OwnInCallback,
    }
}

/// Selects only the callback token carried by the exact pending lane. The executive validates
/// that this token still owns the active callback before any native wait admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialCallbackTransfer<L: Copy + Eq> {
    Root,
    InCallback { lane: L, token: u64 },
}

pub fn initial_callback_transfer<L: Copy + Eq>(
    lane: L, token: Option<u64>,
) -> Option<InitialCallbackTransfer<L>> {
    match token {
        Some(0) => None,
        Some(token) => Some(InitialCallbackTransfer::InCallback { lane, token }),
        None => Some(InitialCallbackTransfer::Root),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialFinishOwner {
    Retired,
    Retained(crate::initial_creation_progress::InitialCreationStep),
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitialFinishDisposition { Redrive, Reply, Fence }

pub fn initial_finish_disposition(
    status: u32, busy_status: u32, owner: InitialFinishOwner,
) -> InitialFinishDisposition {
    use InitialFinishDisposition::*;
    use InitialFinishOwner::*;
    match owner {
        Retired => Reply,
        Retained(crate::initial_creation_progress::InitialCreationStep::PhysicalIndeterminate) =>
            Redrive,
        Retained(_) if status == busy_status => Redrive,
        Retained(_) | Unknown => Fence,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CalloutResult {
    NotEntered(u32),
    Suspended,
    Returned(u32),
    Indeterminate(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessCreateCalloutPhase {
    Pending,
    Invoking,
    Suspended,
    Returned,
    Imported,
    Complete,
    Indeterminate(u32),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessCreateCalloutError {
    StaleProcess,
    InvalidPhase,
}

/// The retained main-thread runtime owns this record from the first provider entry through
/// process retirement. A returned callout must have its provider W32PROCESS imported into the
/// process manager and its PEB Section alias validated before the user loader may run.
/// Suspended and ambiguous effects remain owned and cannot replay.
#[derive(Debug)]
pub struct ProcessCreateCalloutOwner {
    pi: usize,
    process: ProcessIdentity,
    phase: ProcessCreateCalloutPhase,
}

impl ProcessCreateCalloutOwner {
    pub fn new(pi: usize, process: ProcessIdentity) -> Option<Self> {
        process.is_valid().then_some(Self { pi, process, phase: ProcessCreateCalloutPhase::Pending })
    }

    pub const fn phase(&self) -> ProcessCreateCalloutPhase { self.phase }

    pub fn ready(&self, pi: usize, process: ProcessIdentity) -> bool {
        self.pi == pi && self.process == process && self.phase == ProcessCreateCalloutPhase::Complete
    }

    pub fn begin(&mut self, pi: usize, process: ProcessIdentity) -> Result<(), ProcessCreateCalloutError> {
        if self.pi != pi || self.process != process { return Err(ProcessCreateCalloutError::StaleProcess); }
        if self.phase != ProcessCreateCalloutPhase::Pending { return Err(ProcessCreateCalloutError::InvalidPhase); }
        self.phase = ProcessCreateCalloutPhase::Invoking;
        Ok(())
    }

    pub fn record(&mut self, result: CalloutResult) -> Result<(), ProcessCreateCalloutError> {
        if self.phase != ProcessCreateCalloutPhase::Invoking { return Err(ProcessCreateCalloutError::InvalidPhase); }
        self.phase = match result {
            CalloutResult::NotEntered(_) => ProcessCreateCalloutPhase::Pending,
            CalloutResult::Suspended => ProcessCreateCalloutPhase::Suspended,
            CalloutResult::Returned(0) => ProcessCreateCalloutPhase::Returned,
            CalloutResult::Returned(status) | CalloutResult::Indeterminate(status) => {
                ProcessCreateCalloutPhase::Indeterminate(status)
            }
        };
        Ok(())
    }

    /// A wait completes the original provider entry; it never starts another callout. The
    /// process identity must still name the exact owner that entered the provider.
    pub fn resolve_suspended(
        &mut self, pi: usize, process: ProcessIdentity, result: CalloutResult,
    ) -> Result<(), ProcessCreateCalloutError> {
        if self.pi != pi || self.process != process { return Err(ProcessCreateCalloutError::StaleProcess); }
        if self.phase != ProcessCreateCalloutPhase::Suspended { return Err(ProcessCreateCalloutError::InvalidPhase); }
        self.phase = match result {
            CalloutResult::Returned(0) => ProcessCreateCalloutPhase::Returned,
            CalloutResult::Returned(status) | CalloutResult::Indeterminate(status) => {
                ProcessCreateCalloutPhase::Indeterminate(status)
            }
            CalloutResult::NotEntered(_) | CalloutResult::Suspended => {
                return Err(ProcessCreateCalloutError::InvalidPhase);
            }
        };
        Ok(())
    }

    pub fn confirm_projection(
        &mut self, pi: usize, process: ProcessIdentity,
    ) -> Result<(), ProcessCreateCalloutError> {
        if self.pi != pi || self.process != process { return Err(ProcessCreateCalloutError::StaleProcess); }
        if self.phase != ProcessCreateCalloutPhase::Imported { return Err(ProcessCreateCalloutError::InvalidPhase); }
        self.phase = ProcessCreateCalloutPhase::Complete;
        Ok(())
    }

    /// The executive has imported the provider's exact nonzero W32PROCESS into its process
    /// manager. This retained ownership drives the genuine process-exit callout at retirement.
    pub fn confirm_process_import(
        &mut self, pi: usize, process: ProcessIdentity, w32process: u64,
    ) -> Result<(), ProcessCreateCalloutError> {
        if self.pi != pi || self.process != process { return Err(ProcessCreateCalloutError::StaleProcess); }
        if self.phase != ProcessCreateCalloutPhase::Returned || w32process == 0 {
            return Err(ProcessCreateCalloutError::InvalidPhase);
        }
        self.phase = ProcessCreateCalloutPhase::Imported;
        Ok(())
    }

    pub fn fail_projection(&mut self, status: u32) -> Result<(), ProcessCreateCalloutError> {
        if !matches!(self.phase, ProcessCreateCalloutPhase::Returned | ProcessCreateCalloutPhase::Imported) {
            return Err(ProcessCreateCalloutError::InvalidPhase);
        }
        self.phase = ProcessCreateCalloutPhase::Indeterminate(status);
        Ok(())
    }

    pub fn may_retire(&self) -> bool {
        matches!(self.phase, ProcessCreateCalloutPhase::Pending | ProcessCreateCalloutPhase::Complete)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process_identity::{ProcessGeneration, ProcessIdentity};
    use crate::thread_binding::ThreadBinding;

    fn process(generation: u64) -> ProcessIdentity {
        ProcessIdentity { pid: 60, generation: ProcessGeneration::Hosted(generation) }
    }

    fn reply_origin() -> InitialThreadReplyOrigin<u8> {
        let source = ThreadBinding {
            pi: 3, process: ProcessIdentity {
                pid: 50, generation: ProcessGeneration::Hosted(10),
            }, tid: 100, badge: 17, role: 0, tcb: 0x1000, reservations: None,
        };
        let target = ThreadBinding {
            pi: 8, process: process(20), tid: 200, badge: 29,
            role: 0, tcb: 0x2000, reservations: None,
        };
        InitialThreadReplyOrigin::new(source, target).unwrap()
    }

    #[test]
    fn no_effect_busy_preserves_one_reply_and_retries_only_the_same_callout() {
        let origin = reply_origin();
        let mut retry = InitialReplyRetry::new(origin, 41).unwrap();
        let mut callout = ProcessCreateCalloutOwner::new(8, origin.target().process).unwrap();
        assert_eq!(callout.begin(8, origin.target().process), Ok(()));
        assert_eq!(callout.record(CalloutResult::NotEntered(0xc000_009e)), Ok(()));
        assert_eq!(callout.phase(), ProcessCreateCalloutPhase::Pending);
        assert!(!retry.can_redrive(origin.source(), origin.target()),
            "the root must consume its one-time transfer first");
        assert!(retry.take_root_transfer(origin.source()));
        assert!(!retry.take_root_transfer(origin.source()));
        assert!(retry.can_redrive(origin.source(), origin.target()));
        assert!(retry.transition(InitialReplyRetryPhase::AwaitingPage));
        assert_eq!(retry.reply_cap(), 41);
        assert_eq!(callout.begin(8, origin.target().process), Ok(()));
    }

    #[test]
    fn shared_page_busy_blocks_only_fresh_callout_entry() {
        let origin = reply_origin();
        let mut retry = InitialReplyRetry::new(origin, 41).unwrap();
        assert!(retry.take_root_transfer(origin.source()));
        assert!(!retry.can_redrive_while(origin.source(), origin.target(), true, 0));
        assert!(retry.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(retry.can_redrive_while(origin.source(), origin.target(), true, 0),
            "a captured pending wait must still transfer while its page owner is active");
        let mut finishing = InitialReplyRetry::new(origin, 42).unwrap();
        assert!(finishing.take_root_transfer(origin.source()));
        assert!(finishing.transition(InitialReplyRetryPhase::Finishing));
        assert!(finishing.can_redrive_while(origin.source(), origin.target(), true, 0));
    }

    #[test]
    fn failed_no_effect_cleanup_retains_exact_reply_until_owner_retires() {
        let origin = reply_origin();
        let status = 0xc000_0008;
        let mut retry = InitialReplyRetry::new_cancelling(origin, 41, status).unwrap();
        assert_eq!(retry.phase(), InitialReplyRetryPhase::Cancelling(status));
        assert!(!retry.can_redrive(origin.source(), origin.target()));
        assert!(retry.take_root_transfer(origin.source()));
        assert!(retry.can_redrive_while(origin.source(), origin.target(), true, 0));
        assert!(retry.transition(InitialReplyRetryPhase::Cancelling(status)),
            "failed cleanup keeps the exact Reply and reservation pending");
        assert_eq!(retry.reply_cap(), 41);
        assert!(retry.transition(InitialReplyRetryPhase::Replying(status)),
            "terminal reply is allowed only after the caller proves owner retirement");
    }

    #[test]
    fn retained_initial_reply_prevents_all_parked_exit_until_terminal_ack() {
        let origin = reply_origin();
        let status = 0xc000_0008;
        let mut row = InitialReplyRetry::new_cancelling(origin, 41, status).unwrap();
        assert!(row.blocks_terminal_quiescence(),
            "the parked source is not idle while root still owns its Reply");
        assert!(row.take_root_transfer(origin.source()));
        assert!(row.blocks_terminal_quiescence());
        assert!(row.transition(InitialReplyRetryPhase::Replying(status)));
        assert!(row.blocks_terminal_quiescence(),
            "a prepared terminal status is not a delivered Reply");
        assert!(row.transition(InitialReplyRetryPhase::Complete));
        assert!(!row.blocks_terminal_quiescence());

        let mut uncertain = InitialReplyRetry::new(origin, 42).unwrap();
        assert!(uncertain.transition(InitialReplyRetryPhase::ReplyUncertain));
        assert!(uncertain.blocks_terminal_quiescence(),
            "an uncertain physical Reply cannot be discarded by quiescence");
    }

    #[test]
    fn recycled_source_or_target_generation_cannot_adopt_retained_reply() {
        let origin = reply_origin();
        let mut retry = InitialReplyRetry::new(origin, 41).unwrap();
        let stale_source = ThreadBinding { process: ProcessIdentity {
            pid: 50, generation: ProcessGeneration::Hosted(11),
        }, ..origin.source() };
        let stale_target = ThreadBinding { process: process(21), ..origin.target() };
        assert!(!retry.take_root_transfer(stale_source));
        assert!(retry.take_root_transfer(origin.source()));
        assert!(!retry.can_redrive(stale_source, origin.target()));
        assert!(!retry.can_redrive(origin.source(), stale_target));
        assert!(retry.can_redrive(origin.source(), origin.target()));
    }

    #[test]
    fn uncertain_reply_and_entered_transfer_cannot_be_redriven() {
        let origin = reply_origin();
        let mut retry = InitialReplyRetry::new(origin, 41).unwrap();
        assert!(retry.take_root_transfer(origin.source()));
        assert!(retry.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(retry.transition(InitialReplyRetryPhase::ReplyUncertain));
        assert!(!retry.can_redrive(origin.source(), origin.target()));
        assert!(!retry.transition(InitialReplyRetryPhase::SuspendedTransfer));
        let mut transferred = InitialReplyRetry::new(origin, 42).unwrap();
        assert!(transferred.take_root_transfer(origin.source()));
        assert!(transferred.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(transferred.transition(InitialReplyRetryPhase::Transferred));
        assert!(!transferred.can_redrive(origin.source(), origin.target()));
        assert!(!transferred.transition(InitialReplyRetryPhase::Replying(0)));
    }

    #[test]
    fn callback_transfer_uses_only_the_captured_lane_and_nonzero_token() {
        assert_eq!(initial_callback_transfer(7u64, None), Some(InitialCallbackTransfer::Root));
        assert_eq!(initial_callback_transfer(7u64, Some(31)), Some(
            InitialCallbackTransfer::InCallback { lane: 7, token: 31 }));
        assert_eq!(initial_callback_transfer(8u64, Some(31)), Some(
            InitialCallbackTransfer::InCallback { lane: 8, token: 31 }));
        assert_eq!(initial_callback_transfer(7u64, Some(0)), None);
    }

    #[test]
    fn finish_requires_retired_owner_or_a_safe_redrive_phase() {
        use crate::initial_creation_progress::InitialCreationStep;
        use InitialFinishDisposition::*;
        use InitialFinishOwner::*;
        const BUSY: u32 = 0xc000_009e;
        assert_eq!(initial_finish_disposition(0xc000_0005, BUSY, Retired), Reply,
            "copyout failure after committed creation has one terminal reply");
        assert_eq!(initial_finish_disposition(BUSY, BUSY,
            Retained(InitialCreationStep::CommitPs)), Redrive);
        assert_eq!(initial_finish_disposition(0xc000_0001, BUSY,
            Retained(InitialCreationStep::CommitPs)), Fence);
        assert_eq!(initial_finish_disposition(0xc000_0001, BUSY,
            Retained(InitialCreationStep::PublishHandle)), Fence);
        assert_eq!(initial_finish_disposition(0xc000_0001, BUSY,
            Retained(InitialCreationStep::PhysicalIndeterminate)), Redrive);
        assert_eq!(initial_finish_disposition(BUSY, BUSY, Unknown), Fence);
    }

    #[test]
    fn indeterminate_early_process_callout_cannot_replay_for_same_or_recycled_slot() {
        let mut owner = ProcessCreateCalloutOwner::new(7, process(2)).unwrap();
        assert_eq!(owner.begin(7, process(2)), Ok(()));
        assert_eq!(owner.record(CalloutResult::Indeterminate(0xc000_0001)), Ok(()));
        assert!(!owner.ready(7, process(2)));
        assert!(owner.begin(7, process(2)).is_err(), "ambiguous provider effect stays owned");
        assert!(owner.begin(7, process(3)).is_err(), "recycled slot cannot adopt old callout");
    }

    #[test]
    fn only_an_exact_returned_success_opens_the_initial_loader_gate() {
        let mut owner = ProcessCreateCalloutOwner::new(7, process(2)).unwrap();
        assert_eq!(owner.begin(7, process(2)), Ok(()));
        assert_eq!(owner.record(CalloutResult::NotEntered(0xc000_00a3)), Ok(()));
        assert!(!owner.ready(7, process(2)));
        assert_eq!(owner.begin(7, process(2)), Ok(()));
        assert_eq!(owner.record(CalloutResult::Returned(0)), Ok(()));
        assert!(!owner.ready(7, process(2)), "provider process backing still needs PM ownership");
        assert_eq!(owner.confirm_projection(7, process(2)), Err(ProcessCreateCalloutError::InvalidPhase));
        assert_eq!(owner.confirm_process_import(7, process(3), 0x1000),
            Err(ProcessCreateCalloutError::StaleProcess));
        assert_eq!(owner.confirm_process_import(7, process(2), 0),
            Err(ProcessCreateCalloutError::InvalidPhase));
        assert_eq!(owner.confirm_process_import(7, process(2), 0x1000), Ok(()));
        assert!(!owner.ready(7, process(2)), "PEB alias still needs exact validation");
        assert_eq!(owner.confirm_projection(7, process(2)), Ok(()));
        assert!(owner.ready(7, process(2)));
        assert!(!owner.ready(7, process(3)));
        assert!(owner.begin(7, process(2)).is_err(), "completed callout is never replayed");
    }

    #[test]
    fn suspended_callout_retains_exact_owner_until_provider_completion() {
        let mut owner = ProcessCreateCalloutOwner::new(7, process(2)).unwrap();
        assert_eq!(owner.begin(7, process(2)), Ok(()));
        assert_eq!(owner.record(CalloutResult::Suspended), Ok(()));
        assert_eq!(owner.phase(), ProcessCreateCalloutPhase::Suspended);
        assert!(!owner.ready(7, process(2)));
        assert!(!owner.may_retire());
        assert_eq!(owner.begin(7, process(2)), Err(ProcessCreateCalloutError::InvalidPhase));
        assert_eq!(owner.resolve_suspended(7, process(3), CalloutResult::Returned(0)),
            Err(ProcessCreateCalloutError::StaleProcess));
        assert_eq!(owner.resolve_suspended(7, process(2), CalloutResult::NotEntered(0xc000_00a3)),
            Err(ProcessCreateCalloutError::InvalidPhase));
        assert_eq!(owner.resolve_suspended(7, process(2), CalloutResult::Returned(0)), Ok(()));
        assert_eq!(owner.phase(), ProcessCreateCalloutPhase::Returned);
        assert_eq!(owner.resolve_suspended(7, process(2), CalloutResult::Returned(0)),
            Err(ProcessCreateCalloutError::InvalidPhase), "completion cannot be consumed twice");
        assert_eq!(owner.confirm_process_import(7, process(2), 0x1000), Ok(()));
        assert_eq!(owner.confirm_projection(7, process(2)), Ok(()));
        assert!(owner.ready(7, process(2)));
    }

    #[test]
    fn failed_suspended_completion_never_replays_or_opens_loader_gate() {
        for completion in [CalloutResult::Returned(0xc000_0001), CalloutResult::Indeterminate(0xc000_0001)] {
            let mut owner = ProcessCreateCalloutOwner::new(7, process(2)).unwrap();
            assert_eq!(owner.begin(7, process(2)), Ok(()));
            assert_eq!(owner.record(CalloutResult::Suspended), Ok(()));
            assert_eq!(owner.resolve_suspended(7, process(2), completion), Ok(()));
            assert_eq!(owner.phase(), ProcessCreateCalloutPhase::Indeterminate(0xc000_0001));
            assert!(!owner.ready(7, process(2)));
            assert!(!owner.may_retire());
            assert_eq!(owner.begin(7, process(2)), Err(ProcessCreateCalloutError::InvalidPhase));
        }
    }

    #[test]
    fn transferred_initial_thread_reply_tracks_source_and_target_independently() {
        use crate::thread_binding::ThreadBinding;

        let source = ThreadBinding {
            pi: 3, process: ProcessIdentity { pid: 50, generation: ProcessGeneration::Hosted(10) },
            tid: 100, badge: 17, role: 0u8,
            tcb: 0x1000, reservations: None,
        };
        let target = ThreadBinding {
            pi: 8, process: process(20), tid: 200, badge: 29, role: 0u8,
            tcb: 0x2000, reservations: None,
        };
        let origin = InitialThreadReplyOrigin::new(source, target).unwrap();
        let mut reply = crate::hosted_return_target::HostedReturnTarget::<u8>::new(41, None).unwrap();
        assert_eq!(origin.target(), target);
        assert_eq!(origin.source(), source);
        for stale in [target, ThreadBinding { process: ProcessIdentity {
            pid: 50, generation: ProcessGeneration::Hosted(11),
        }, ..source },
            ThreadBinding { tcb: 0x3000, ..source }]
        {
            assert!(!origin.request_source_abandonment(stale, &mut reply));
            assert!(reply.delivery().is_some());
        }
        assert!(origin.request_source_abandonment(source, &mut reply));
        assert!(reply.delivery().is_none());
        assert!(!reply.can_resume(), "Reply retirement still requires mechanism acknowledgements");
        assert!(origin.request_source_abandonment(source, &mut reply),
            "exact repeated teardown preserves the same retirement intent");
    }

    #[test]
    fn source_abandonment_does_not_cancel_the_entered_target_callout() {
        use crate::thread_binding::ThreadBinding;

        let source = ThreadBinding {
            pi: 3, process: ProcessIdentity { pid: 50, generation: ProcessGeneration::Hosted(10) },
            tid: 100, badge: 17, role: 0u8,
            tcb: 0x1000, reservations: None,
        };
        let target = ThreadBinding {
            pi: 8, process: process(20), tid: 200, badge: 29, role: 0u8,
            tcb: 0x2000, reservations: None,
        };
        let mut callout = ProcessCreateCalloutOwner::new(target.pi, target.process).unwrap();
        callout.begin(target.pi, target.process).unwrap();
        callout.record(CalloutResult::Suspended).unwrap();
        let origin = InitialThreadReplyOrigin::new(source, target).unwrap();
        let mut reply = crate::hosted_return_target::HostedReturnTarget::<u8>::new(41, None).unwrap();
        assert!(origin.request_source_abandonment(source, &mut reply));
        assert!(reply.delivery().is_none());
        assert_eq!(callout.phase(), ProcessCreateCalloutPhase::Suspended);
        assert!(!callout.may_retire());
        assert_eq!(callout.resolve_suspended(
            target.pi, target.process, CalloutResult::Returned(0),
        ), Ok(()));
        assert!(reply.delivery().is_none());
        assert_eq!(callout.resolve_suspended(
            target.pi, target.process, CalloutResult::Returned(0),
        ), Err(ProcessCreateCalloutError::InvalidPhase));
    }

    /// The dormant target thread of `reply_origin`, as a ProcessManager-admitted caller, plus a
    /// sibling thread of the same process whose GUI row is foreign to this callout.
    fn gui_callers() -> (InitialThreadReplyOrigin<u8>, ProviderLogicalCaller, ProviderLogicalCaller) {
        let mut pm = nt_process::ProcessManager::new();
        let pid = pm.create_process("gui-target", None, None);
        let tid = pm.create_thread(pid, 0x5000, 0, false).unwrap();
        let sibling = pm.create_thread(pid, 0x6000, 0, false).unwrap();
        let identity = ProcessIdentity { pid, generation: ProcessGeneration::Hosted(20) };
        let target = ThreadBinding {
            pi: 8, process: identity, tid: u64::from(tid), badge: 29,
            role: 0, tcb: 0x2000, reservations: None,
        };
        let origin = InitialThreadReplyOrigin::new(reply_origin().source(), target).unwrap();
        let own = ProviderLogicalCaller::capture(target, pm.thread_lifetime(tid).unwrap()).unwrap();
        let foreign = ProviderLogicalCaller::capture(
            ThreadBinding { tid: u64::from(sibling), badge: 31, tcb: 0x3000, ..target },
            pm.thread_lifetime(sibling).unwrap(),
        ).unwrap();
        (origin, own, foreign)
    }

    #[test]
    fn an_initial_callout_selects_only_its_own_target_gui_row() {
        let (origin, own, foreign) = gui_callers();
        assert_eq!(initial_gui_row(origin, Some(own), None), InitialGuiRow::Own);
        assert_eq!(initial_gui_row(origin, Some(foreign), None), InitialGuiRow::Foreign,
            "another thread's GUI copyout must never carry this callout's source Reply");
        assert_eq!(initial_gui_row(origin, None, None), InitialGuiRow::Foreign,
            "a row without a logical caller cannot prove it belongs to the target");
        let target = origin.target();
        for stale in [
            ThreadBinding { tcb: target.tcb + 1, ..target },
            ThreadBinding { badge: target.badge + 1, ..target },
            ThreadBinding { pi: target.pi + 1, ..target },
            ThreadBinding { process: ProcessIdentity {
                generation: ProcessGeneration::Hosted(21), ..target.process
            }, ..target },
        ] {
            let stale = InitialThreadReplyOrigin::new(origin.source(), stale).unwrap();
            assert_eq!(initial_gui_row(stale, Some(own), None), InitialGuiRow::Foreign,
                "a recycled TCB, badge, slot or process generation is not the target");
        }
    }

    #[test]
    fn a_tokened_own_row_is_an_invariant_break_and_a_foreign_one_never_blocks() {
        let (origin, own, foreign) = gui_callers();
        // The target's initial thread has never entered user mode, so it owns no callback.
        assert_eq!(initial_gui_row(origin, Some(own), Some(5)), InitialGuiRow::OwnInCallback);
        assert_eq!(initial_gui_row(origin, Some(foreign), Some(5)), InitialGuiRow::Foreign);
    }

    /// Every pending kind the callout can take (GUI copyout, Receive, service, provider and
    /// LPC waits) is owned by exactly the target thread's logical caller.
    #[test]
    fn only_the_target_threads_logical_caller_owns_a_pending_dispatch() {
        let (origin, own, foreign) = gui_callers();
        assert!(initial_target_caller(origin, Some(own)));
        assert!(!initial_target_caller(origin, Some(foreign)),
            "another thread's pending wait must never carry this callout's source Reply");
        assert!(!initial_target_caller(origin, None));
        let stale = InitialThreadReplyOrigin::new(
            origin.source(), ThreadBinding { tcb: origin.target().tcb + 1, ..origin.target() },
        ).unwrap();
        assert!(!initial_target_caller(stale, Some(own)));
    }

    #[test]
    fn a_missing_own_dispatch_redrives_once_per_owner_change() {
        let origin = reply_origin();
        let mut retry = InitialReplyRetry::new(origin, 41).unwrap();
        assert!(retry.take_root_transfer(origin.source()));
        assert!(retry.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(retry.transition(InitialReplyRetryPhase::AwaitingOwnDispatch(7)));
        assert!(!retry.can_redrive_while(origin.source(), origin.target(), false, 7),
            "no pending owner was published or settled: re-evaluating would spin");
        assert!(retry.can_redrive_while(origin.source(), origin.target(), false, 8));
        assert!(retry.can_redrive_while(origin.source(), origin.target(), true, 8),
            "a page-busy fence applies only to fresh callout entry");
        assert!(retry.transition(InitialReplyRetryPhase::AwaitingOwnDispatch(8)));
        assert!(!retry.can_redrive_while(origin.source(), origin.target(), false, 8));
        assert!(retry.blocks_terminal_quiescence(), "the waiting source Reply is still owned");
        assert!(!retry.transition(InitialReplyRetryPhase::Replying(0)));
        assert!(!retry.transition(InitialReplyRetryPhase::AwaitingPage));
        assert!(retry.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(retry.can_redrive_while(origin.source(), origin.target(), false, 8),
            "an ordinary no-effect transfer refusal is not gated on owner changes");
        assert!(retry.transition(InitialReplyRetryPhase::AwaitingOwnDispatch(9)));
        assert!(retry.transition(InitialReplyRetryPhase::Transferred));
        let mut uncertain = InitialReplyRetry::new(origin, 42).unwrap();
        assert!(uncertain.transition(InitialReplyRetryPhase::SuspendedTransfer));
        assert!(uncertain.transition(InitialReplyRetryPhase::AwaitingOwnDispatch(1)));
        assert!(uncertain.transition(InitialReplyRetryPhase::ReplyUncertain));
        assert!(!InitialReplyRetry::new(origin, 43).unwrap()
            .transition(InitialReplyRetryPhase::AwaitingOwnDispatch(1)),
            "only a suspended transfer can wait for its own dispatch");
    }
}
