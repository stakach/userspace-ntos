use super::*;
use nt_component_suspension::SuspensionError;
use nt_user_callback::SharedPageLeaseError;

fn refusal(check: ReceiveBoundaryCheck, cause: ReceiveBoundaryCause) -> ReceiveBoundaryRefusal {
    ReceiveBoundaryRefusal::new(check, cause)
}

fn page_boundary(stop: PageBoundaryStop) -> ReceiveStopReceipt {
    ReceiveStopReceipt::PageBoundary { child: 7, parent: 3, stop }
}

fn row(completion: ChildAckCompletion) -> ChildAckRow {
    ChildAckRow {
        attempt_pending: false,
        acknowledged: false,
        completion,
        settlement_rejected: false,
    }
}

/// Every stop keeps the exit reason its site recorded before #727, so existing reproduction
/// receipts and KVM log greps still match.
#[test]
fn each_site_keeps_its_exit_reason() {
    let fault = ChildFaultStop {
        capture: ChildFaultCapture::Resident,
        effect: ChildFaultEffect::NoEffect,
        status: 0xC000_0005,
    };
    let ack = ChildAckStop {
        send: ChildAckSend::NotSent,
        retention: ReceiveRetention::UndeliveredReply,
    };
    let holder = PageHolderStop {
        decision: PageHolderDecision::NoProgress,
        stage: PageHolderStage::NoHolderPass,
        holder: PageHolderState::None,
        dispatch: 0,
    };
    for (receipt, reason) in [
        (page_boundary(PageBoundaryStop::NoBoundary), &b"receive-page-boundary-retained"[..]),
        (ReceiveStopReceipt::ChildFault(fault), b"receive-child-fault-retained"),
        (ReceiveStopReceipt::ChildAck(ack), b"receive-child-ack-retained"),
        (ReceiveStopReceipt::PageHolder { child: 7, parent: 3, stop: holder },
            b"receive-page-holder-retained"),
        (ReceiveStopReceipt::PageInIdentity(PageInIdentityStop::SelectedWhileOwned),
            b"receive-child-pagein-identity"),
        (ReceiveStopReceipt::PageInShot(ReceiveWakeRefusal::NoDeadline),
            b"receive-child-pagein-shot"),
    ] {
        assert_eq!(receipt.reason(), reason, "{receipt:?}");
    }
}

/// Section 1.1: identity contradictions stop, page claims are contained and no-effect
/// refusals may retry.
#[test]
fn page_boundary_sub_causes_follow_the_design_classes() {
    use ReceiveBoundaryCause as Cause;
    use ReceiveBoundaryCheck as Check;
    for stop in [
        PageBoundaryStop::OtherBlocker { child: 9, parent: 4 },
        PageBoundaryStop::OtherBoundary { child: 9, parent: 4 },
        PageBoundaryStop::ChildNotExact,
        PageBoundaryStop::ReplyNotOwned,
        PageBoundaryStop::NoBoundary,
        PageBoundaryStop::Boundary(refusal(Check::SettlementRejected, Cause::None)),
        PageBoundaryStop::Boundary(refusal(Check::ParentMissing, Cause::None)),
        PageBoundaryStop::Boundary(refusal(Check::ParentScope, Cause::Ingress(11))),
        PageBoundaryStop::Boundary(refusal(Check::ReceiveFrame, Cause::None)),
        PageBoundaryStop::Boundary(refusal(Check::FrameIdentity, Cause::None)),
        PageBoundaryStop::Boundary(refusal(Check::LeaseSnapshot, Cause::None)),
        PageBoundaryStop::Boundary(refusal(Check::Readiness,
            Cause::Lane(LaneError::Suspension(SuspensionError::NotTop)))),
        PageBoundaryStop::Boundary(refusal(Check::Readiness, Cause::Lane(LaneError::WrongBinding))),
        PageBoundaryStop::Boundary(refusal(Check::Readiness, Cause::Lane(LaneError::InvalidPhase))),
    ] {
        assert_eq!(page_boundary(stop).class(), StopClass::Stop, "{stop:?}");
    }
    for stop in [
        PageBoundaryStop::Boundary(refusal(Check::PageRejected,
            Cause::Page(SharedPageLeaseError::Uncertain))),
        PageBoundaryStop::Boundary(refusal(Check::PageFenced,
            Cause::Page(SharedPageLeaseError::NotTop))),
    ] {
        assert_eq!(page_boundary(stop).class(), StopClass::Contain, "{stop:?}");
    }
    for stop in [
        PageBoundaryStop::ReplyMainSlotBusy,
        PageBoundaryStop::Boundary(refusal(Check::CallbackStorage, Cause::None)),
    ] {
        assert_eq!(page_boundary(stop).class(), StopClass::Retry, "{stop:?}");
    }
}

/// Section 1.3: the row observation separates A, B, C1, C2 and D. C1 is an acknowledged
/// child that the old receipt reported as "not delivered".
#[test]
fn the_child_ack_row_names_how_far_the_ack_got() {
    assert_eq!(ChildAckSend::observe(None), ChildAckSend::RowMissing);
    assert_eq!(ChildAckSend::observe(Some(row(ChildAckCompletion::None))), ChildAckSend::NotSent);
    assert_eq!(ChildAckSend::observe(Some(ChildAckRow {
        attempt_pending: true, ..row(ChildAckCompletion::None)
    })), ChildAckSend::Indeterminate);
    assert_eq!(ChildAckSend::observe(Some(ChildAckRow {
        acknowledged: true, ..row(ChildAckCompletion::None)
    })), ChildAckSend::AcknowledgedUnfinished);
    assert_eq!(ChildAckSend::observe(Some(ChildAckRow {
        acknowledged: true, settlement_rejected: true, ..row(ChildAckCompletion::Acknowledged)
    })), ChildAckSend::SettlementRejected);
    assert_eq!(ChildAckSend::observe(Some(ChildAckRow {
        acknowledged: true, ..row(ChildAckCompletion::Acknowledged)
    })), ChildAckSend::Settled);
    assert_eq!(ChildAckSend::observe(Some(row(ChildAckCompletion::Ended))), ChildAckSend::Ended);
}

#[test]
fn child_ack_classes_follow_the_send_then_the_receive() {
    let ack = |send, retention| ReceiveStopReceipt::ChildAck(ChildAckStop { send, retention });
    let unsettled = ReceiveRetention::UnsettledChild;
    assert_eq!(ack(ChildAckSend::NotSent, unsettled).class(), StopClass::Contain);
    assert_eq!(ack(ChildAckSend::Indeterminate, unsettled).class(), StopClass::Contain);
    assert_eq!(ack(ChildAckSend::AcknowledgedUnfinished, unsettled).class(), StopClass::Retry);
    assert_eq!(ack(ChildAckSend::SettlementRejected, unsettled).class(), StopClass::Stop);
    assert_eq!(ack(ChildAckSend::RowMissing, unsettled).class(), StopClass::Stop);
    assert_eq!(ack(ChildAckSend::Settled, ReceiveRetention::HandoffExcluded).class(),
        StopClass::Stop);
    let fenced = refusal(ReceiveBoundaryCheck::PageFenced, ReceiveBoundaryCause::None);
    assert_eq!(ack(ChildAckSend::Settled, ReceiveRetention::Boundary(fenced)).class(),
        StopClass::Contain, "D follows the page-boundary classification");
}

#[test]
fn page_holder_classes_leave_uncertain_holders_to_their_own_owner() {
    let holder = |decision, holder| ReceiveStopReceipt::PageHolder {
        child: 7,
        parent: 3,
        stop: PageHolderStop { decision, stage: PageHolderStage::NoPermit, holder, dispatch: 5 },
    };
    use PageHolderDecision::{BudgetExhausted, NoProgress};
    assert_eq!(holder(NoProgress, PageHolderState::Active).class(), StopClass::Retry);
    assert_eq!(holder(BudgetExhausted, PageHolderState::Active).class(), StopClass::Contain);
    for state in [PageHolderState::Uncertain, PageHolderState::UncertainReservation] {
        assert_eq!(holder(BudgetExhausted, state).class(), StopClass::Stop);
        assert_eq!(holder(NoProgress, state).class(), StopClass::Stop);
    }
}

#[test]
fn faults_are_contained_and_lost_wakes_stop() {
    for effect in [ChildFaultEffect::NoEffect, ChildFaultEffect::Unproven] {
        let fault = ChildFaultStop { capture: ChildFaultCapture::NativeImage, effect, status: 1 };
        assert_eq!(ReceiveStopReceipt::ChildFault(fault).class(), StopClass::Contain);
    }
    for wake in [ReceiveWakeRefusal::NoDeadline, ReceiveWakeRefusal::HolderExpired,
        ReceiveWakeRefusal::TimerUnavailable, ReceiveWakeRefusal::TimerProgramFailed]
    {
        assert_eq!(ReceiveStopReceipt::PageInShot(wake).class(), StopClass::Stop);
    }
    for (stop, class) in [
        (PageInIdentityStop::SelectedWhileOwned, StopClass::Stop),
        // Settling the page-in already reconciled an acknowledged Reply (#727 7g).
        (PageInIdentityStop::ReplyStillEntered, StopClass::Stop),
        (PageInIdentityStop::RetainedChildRedelivered, StopClass::Stop),
        // An untouched Call was rejected instead, so this one was partly returned.
        (PageInIdentityStop::UnrelatedDeferRefused, StopClass::Stop),
    ] {
        assert_eq!(ReceiveStopReceipt::PageInIdentity(stop).class(), class, "{stop:?}");
    }
}

/// #727 7f: Install and Consume compare fixed identities, so trying again gives the same answer.
#[test]
fn an_identity_refusal_at_the_boundary_is_a_stop() {
    use crate::receive_boundary_refusal::{
        ReceiveBoundaryCause as Cause, ReceiveBoundaryCheck as Check,
    };
    for stop in [refusal(Check::Install, Cause::Ingress(8)), refusal(Check::Consume, Cause::Ingress(11))] {
        assert_eq!(boundary_class(stop), StopClass::Stop, "{stop:?}");
    }
}
