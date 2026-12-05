//! Exact selected-Receive page ownership and one-holder progress receipts.

use super::*;

pub(crate) fn pending_is_page_holder(
    pending: PendingComponentDispatch,
    identity: nt_user_callback::SharedPageLeaseIdentity,
) -> bool {
    let (dispatch, client) = match pending {
        PendingComponentDispatch::Provider(pending) => (pending.dispatch, pending.client),
        PendingComponentDispatch::Lpc(pending) => (pending.dispatch, pending.client),
        PendingComponentDispatch::Receive(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::ServiceWait(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::RootMaintenance(pending) =>
            (pending.snapshot.dispatch, pending.snapshot.client),
        PendingComponentDispatch::NestedRestore(_) | PendingComponentDispatch::GuiCopyout(_) =>
            return false,
    };
    dispatch == identity.dispatch
        && win32k_glue::shared_page_client_identity(client) == identity.client
}

/// Read-only evidence for one exact blocking page dispatch. Neither the current holder nor a
/// matching lane number alone grants a retry; the host gate compares the whole receipt.
unsafe fn receive_page_holder_receipt(
    identity: nt_user_callback::SharedPageLeaseIdentity,
) -> nt_user_host::receive_page_progress::ReceivePageProgressReceipt {
    use nt_component_suspension::SuspensionPhase;
    use nt_user_host::receive_page_progress::{
        ReceivePageFramePhase as Phase, ReceivePageFrameReceipt as Frame,
        ReceivePageProgressReceipt as Receipt, ReceivePageTerminalReceipt as Terminal,
    };
    let holder = crate::win32k_shared_page_authority::current_holder();
    let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
    let frame = lanes.top(identity.dispatch.lane).ok().flatten().and_then(|frame| {
        let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else { return None };
        if frame.owner.dispatch_id != identity.dispatch.dispatch_id
            || !pending_is_page_holder(hosted.pending, identity) { return None; }
        let phase = match frame.phase {
            SuspensionPhase::Waiting => Phase::Waiting,
            SuspensionPhase::Selected { .. } => Phase::Selected,
            SuspensionPhase::Resuming { .. } => Phase::Resuming,
            SuspensionPhase::ResumingChildParked { .. } => Phase::ChildParked,
            SuspensionPhase::ResumingChildQuarantined { .. }
                | SuspensionPhase::ResumeRefused { .. } => Phase::Quarantined,
            SuspensionPhase::Cancelled { .. } => Phase::Cancelled,
            _ => Phase::Other,
        };
        Some(Frame { lane: identity.dispatch.lane, owner: frame.owner,
            key: frame.key, admission_sequence: frame.admission_sequence, phase })
    });
    let terminal = lanes.terminal_identities().find_map(|terminal| {
        if terminal.lane() != identity.dispatch.lane
            || terminal.owner().dispatch_id != identity.dispatch.dispatch_id { return None; }
        let binding = lanes.binding(terminal.lane()).ok()?;
        let view = lanes.terminal(terminal, binding.reply_object).ok()?;
        if !view.frame.continuation.hosted().is_some_and(|hosted|
            pending_is_page_holder(hosted.pending, identity)) { return None; }
        Some(Terminal { identity: terminal, phase: view.phase })
    });
    Receipt { holder, frame, terminal }
}

/// One selected, authenticated progress pass for the dispatch blocking a parked Receive's
/// page. A different ready continuation can never run while the Receive parent is held.
pub(crate) unsafe fn progress_receive_page_holder(
    handler: *mut ExecNtHandler,
) -> Option<(nt_user_host::receive_page_progress::ReceivePageProgressReceipt,
             nt_user_host::receive_page_progress::ReceivePageProgressReceipt)> {
    let nt_user_callback::SharedPageCurrentHolder::Active(identity) =
        crate::win32k_shared_page_authority::current_holder() else { return None };
    let before = receive_page_holder_receipt(identity);
    let resume = {
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        lanes.next_resumable_if(|frame| {
            frame.owner.dispatch_id == identity.dispatch.dispatch_id
                && matches!(frame.continuation,
                    ComponentNativeContinuation::Hosted(hosted)
                        if pending_is_page_holder(hosted.pending, identity)
                            && eligible(&(*handler).pm, frame.continuation))
        })
    };
    if let Some(resume) = resume.filter(|resume| resume.lane == identity.dispatch.lane) {
        if let Some(selected) = candidate(resume).filter(|candidate| {
            candidate.owner.dispatch_id == identity.dispatch.dispatch_id
                && matches!(candidate.continuation,
                    ComponentNativeContinuation::Hosted(hosted)
                        if pending_is_page_holder(hosted.pending, identity))
        }) {
            // A returned pump can rearm without parking the page. Only an exact changed
            // authority/frame/terminal receipt below may authorize the next root turn.
            let _ = run_hosted(handler, selected);
        }
    }
    // A pump may already have returned into a terminal row. Drain only this exact lane epoch
    // and win32k dispatch; the held Receive child excludes unrelated terminal delivery.
    if let (Ok(Some(dispatch)), Some(ctx)) = (
        (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .active_dispatch_identity(identity.dispatch.lane), (*handler).loop_ctx,
    ) {
        let _ = component_terminal::drain_exact_page_holder(
            &mut *handler, &mut *ctx.procs, &mut *ctx.pfilled, identity, dispatch,
        );
    }
    Some((before, receive_page_holder_receipt(identity)))
}

/// Authenticate the selected Receive frame before its child permit or parent Reply moves.
/// The returned token is the exclusive physical page claim, not a readiness observation.
pub(crate) unsafe fn claim_receive_page(
    parent: &crate::spawn_hosts::shared_ingress::owner::runtime::nested::ParkedParentHandle,
    child: nt_component_suspension::ExternalAdmissionKey,
) -> Result<crate::win32k_shared_page_authority::ReceivePageClaim,
            crate::spawn_hosts::shared_ingress::owner::runtime::Error> {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    let (identity, saved) = runtime::nested::with_receive_scope(parent, |scope| {
        let dispatch = scope.dispatch();
        let lane = dispatch.lane();
        let key = nt_component_suspension::SuspensionKey::receive(child.admission_sequence());
        let lanes = &*core::ptr::addr_of!(COMPONENT_SUSPENSIONS);
        let frame = lanes
            .frame(lane, key)
            .map_err(|_| runtime::Error::Admission)?
            .ok_or(runtime::Error::Admission)?;
        let ComponentNativeContinuation::Hosted(continuation) = frame.continuation else {
            return Err(runtime::Error::Admission);
        };
        let PendingComponentDispatch::Receive(pending) = continuation.pending else {
            return Err(runtime::Error::Admission);
        };
        if pending.yielded.parent != scope.identity()
            || pending.yielded.child != child
            || pending.yielded.owner != frame.owner
            || pending.snapshot.dispatch.lane != lane
            || pending.snapshot.dispatch.dispatch_id != frame.owner.dispatch_id
            || !continuation.return_target.can_resume()
            || !win32k_glue::win32k_client_context_is_admitted(pending.snapshot.client)
        {
            return Err(runtime::Error::Admission);
        }
        // The same validator runs again at the actual Waiting-to-Resuming transition. This
        // observation only rejects a buried/stale frame before taking the exclusive page.
        lanes.receive_restore_readiness(scope, key, frame.owner, child)
            .map_err(|_| runtime::Error::Admission)?;
        let identity = nt_user_callback::SharedPageLeaseIdentity {
            dispatch: pending.snapshot.dispatch,
            client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
        };
        let saved = pending.snapshot.shared_resume.lease_snapshot(pending.snapshot.client)
            .ok_or(runtime::Error::Admission)?;
        if pending.yielded.shared_resume.lease_snapshot(pending.snapshot.client) != Some(saved) {
            return Err(runtime::Error::Admission);
        }
        Ok((identity, saved))
    })?;
    match crate::win32k_shared_page_authority::claim_parked_receive(identity, saved) {
        Ok(claim) => Ok(claim),
        Err(crate::win32k_shared_page_authority::ReceivePageClaimRefusal::Busy) =>
            Err(runtime::Error::PageBusy(runtime::ReceivePageBlocker {
                parent: parent.identity(), child,
            })),
        Err(crate::win32k_shared_page_authority::ReceivePageClaimRefusal::Rejected(_)) =>
            Err(runtime::Error::Admission),
        Err(crate::win32k_shared_page_authority::ReceivePageClaimRefusal::Fenced(_)) =>
            Err(runtime::Error::Retain),
    }
}
