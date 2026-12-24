//! An ordinary provider dispatch parked in its own service wait (#420, #427 A).
//!
//! The root enters an ordinary IRP dispatch by pumping the provider's lane. A provider that
//! waits inside that dispatch (`KeWaitForSingleObject`, a guarded mutex, a spin wait) stops
//! its lane in a parked service Call. The wake may depend on any other hosted syscall: condrv
//! waits in cmd's DEVICE_CONTROL until conhost answers with its own IRP. If the root kept
//! receiving inside the pump, or awaited the pump in a root progress loop, no hosted syscall
//! would be delivered and that wake could never come.
//!
//! So when an owner outside the pump keeps its continuation (a File row), and no other pump's
//! receive encloses it, the pump yields to the root loop instead. The parked Call, its Reply
//! and the lane's suspension frame stay with the shared ingress owner, the pump's receive half
//! stays with the File row, and the dispatch's caller keeps waiting on its own Reply. The wait's wake (its signal or timeout)
//! acknowledges the parked Call; once the provider's next Call is retained the File row
//! resumes exactly that receive half.

/// What an entered pump knows when its own lane has stopped in a parked service Call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ParkedDispatch {
    /// The pump's own lane is suspended in its own parked service Call.
    pub own_wait_parked: bool,
    /// An owner outside the pump keeps an unfinished pump and resumes it at a root boundary.
    pub owner_keeps_continuation: bool,
    /// The pump runs inside another lane's service, whose parent it holds parked.
    pub nested_in_lane: bool,
    /// The pump was entered inside another pump's receive (its nested File work, DPC or IRQ
    /// pass), even one whose own lane is parked rather than running.
    pub enclosing_receive: bool,
    /// The enclosing scheduler can retain this exact receive half. The adapter still must
    /// authenticate its dispatch, Reply and wait token before the transfer.
    pub enclosed_receive_retainer: bool,
}

/// The entered shared receive's next step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ParkedDispatchReceive {
    /// Keep receiving on the provider's lane inside this pump.
    Continue,
    /// Unwind the pump to its owner; the root loop delivers other work until the wake.
    YieldToRoot,
    /// Unwind this child receive to the enclosing owner's retained continuation before a
    /// physical Receive can block across its service ACK.
    TransferEnclosed,
}

/// Only a dispatch with an owner for its continuation can leave its parked wait. A pump nobody
/// keeps has no receive half to resume.
///
/// The owner resumes the receive half only at a root boundary. An enclosing receive keeps root
/// off that boundary until its own service settles, and that service may be waiting on this very
/// dispatch (partmgr's partition READ to disk in boot 44950677448). Only a durable enclosing
/// retainer can instead keep both receives while root services the ACK. Without it, this
/// dispatch keeps receiving on its own stack. A running nested lane may transfer only to that
/// durable enclosing owner; it cannot yield an unowned receive to the root.
pub const fn parked_dispatch_receive(dispatch: ParkedDispatch) -> ParkedDispatchReceive {
    if !dispatch.own_wait_parked || !dispatch.owner_keeps_continuation {
        return ParkedDispatchReceive::Continue;
    }
    if dispatch.enclosing_receive {
        return if dispatch.enclosed_receive_retainer {
            ParkedDispatchReceive::TransferEnclosed
        } else {
            ParkedDispatchReceive::Continue
        };
    }
    if dispatch.nested_in_lane { return ParkedDispatchReceive::Continue; }
    ParkedDispatchReceive::YieldToRoot
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enclosed_parked_wait_transfers_only_to_a_receive_retainer() {
        let nested = ParkedDispatch {
            own_wait_parked: true,
            owner_keeps_continuation: true,
            nested_in_lane: false,
            enclosing_receive: true,
            enclosed_receive_retainer: true,
        };
        assert_eq!(
            parked_dispatch_receive(nested),
            ParkedDispatchReceive::TransferEnclosed,
            "an ACK can arrive before a later Call, so the enclosed physical Receive cannot block",
        );
        assert_eq!(
            parked_dispatch_receive(ParkedDispatch { enclosed_receive_retainer: false, ..nested }),
            ParkedDispatchReceive::Continue,
            "without a durable receive owner, the receive must remain on its stack",
        );
        assert_eq!(
            parked_dispatch_receive(ParkedDispatch { own_wait_parked: false, ..nested }),
            ParkedDispatchReceive::Continue,
        );
    }

    #[test]
    fn nested_enclosed_wait_with_durable_parent_transfers_before_ack() {
        let nested = ParkedDispatch {
            own_wait_parked: true,
            owner_keeps_continuation: true,
            nested_in_lane: true,
            enclosing_receive: true,
            enclosed_receive_retainer: true,
        };
        assert_eq!(parked_dispatch_receive(nested),
            ParkedDispatchReceive::TransferEnclosed,
            "a nested parent retained by the scheduler must not block its receive across ACK",
        );
        assert_eq!(parked_dispatch_receive(ParkedDispatch {
            enclosing_receive: false, ..nested
        }), ParkedDispatchReceive::Continue,
            "a running nested lane cannot yield without an enclosing receive owner");
    }
}

/// Whether a pump may leave its own parked wait at root. Its owner must keep the continuation,
/// and the pump must not itself be holding another one: an outer parent it parked, or the
/// service step that is running it. The answer changes when that parent is restored.
pub const fn may_yield_at_root(
    owner_keeps_continuation: bool,
    outer_parent: bool,
    continuing_service: bool,
) -> bool {
    owner_keeps_continuation && !outer_parent && !continuing_service
}

#[cfg(test)]
mod root_yield_tests {
    use super::may_yield_at_root;

    #[test]
    fn only_a_pump_that_holds_no_other_owner_yields_at_root() {
        assert!(may_yield_at_root(true, false, false));
        assert!(!may_yield_at_root(true, true, false), "its parked parent would stay parked");
        assert!(!may_yield_at_root(true, false, true), "the continuing service holds the pump");
        assert!(!may_yield_at_root(false, false, false), "no owner keeps the continuation");
    }
}

/// How a File owner settles a pump that came back unfinished.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnfinishedSettle {
    /// The File row keeps the continuation; a later root boundary resumes it.
    Keep,
    /// The ordinary service-continuation settlement (which may await the pump at root).
    Settle,
}

/// A pump parked in its own wait is kept even where the root could block: the root progress
/// loop does not deliver hosted syscalls, and the wake may need one.
pub const fn settle_unfinished(
    awaiting_own_wake: bool,
    outer_parent: bool,
    continuing_service: bool,
    scheduler_active: bool,
    root_may_block: bool,
) -> UnfinishedSettle {
    settle_unfinished_with_root_retry(awaiting_own_wake, outer_parent, continuing_service,
        scheduler_active, root_may_block, false)
}

/// The native caller may supply an exact retained File owner and parentless
/// retryable restore witness. This is a settlement decision only: the physical
/// ticket, invocation, receive and Reply remain with their current owners.
/// Neither an enclosing parent nor a continuing service may be displaced.
/// The legacy settlement remains available to callers without that witness.
pub const fn settle_unfinished_with_root_retry(
    awaiting_own_wake: bool,
    outer_parent: bool,
    continuing_service: bool,
    scheduler_active: bool,
    root_may_block: bool,
    exact_retained_restore: bool,
) -> UnfinishedSettle {
    if outer_parent || continuing_service {
        UnfinishedSettle::Settle
    } else if exact_retained_restore || awaiting_own_wake || scheduler_active || !root_may_block {
        UnfinishedSettle::Keep
    } else {
        UnfinishedSettle::Settle
    }
}

/// A kept dispatch pump as its owner sees it at a root boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeptDispatchTurn {
    /// Its continuation is ready: resume it now.
    Resume,
    /// It is parked in its own wait, whose wake has not been acknowledged: keep it unchanged.
    AwaitWake,
    /// Neither: an uncertain stop, fenced and never replayed.
    Fence,
}

/// `ready` is the continuation's exact retry readiness; `awaiting_own_wake` that it stopped
/// in its own parked service wait. A re-parked dispatch is live, not uncertain.
pub const fn kept_dispatch_turn(ready: bool, awaiting_own_wake: bool) -> KeptDispatchTurn {
    if ready {
        KeptDispatchTurn::Resume
    } else if awaiting_own_wake {
        KeptDispatchTurn::AwaitWake
    } else {
        KeptDispatchTurn::Fence
    }
}
