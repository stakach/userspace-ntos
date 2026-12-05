//! Exact parent-page handoff after a direct source IOCTL terminal.
//!
//! The source Work keeps its validated ACK and remains unretired until this boundary
//! restores the page owned by the matching retained ServiceWait continuation. A Busy
//! refusal has no effect; a later attempt uses the same Work and never re-enters it.

use super::*;

pub(crate) enum DirectSourcePageHandoff {
    Applied,
    Retry(crate::driver_launch::hosted_kernel_win32k_source_ioctl::SettledIoctlTerminal),
    Fenced(crate::driver_launch::hosted_kernel_win32k_source_ioctl::SettledIoctlTerminal),
}

type Key = crate::driver_launch::hosted_kernel_win32k_source_ioctl::NestedIoctlKey;

fn exact_wait(pending: win32k_glue::PendingServiceWaitDispatch, key: Key) -> bool {
    pending.yielded.route == key.route
        && pending.yielded.dispatch == key.dispatch
        && pending.yielded.reply == key.reply
        && pending.yielded.token == key.token
        && pending.snapshot.dispatch.lane == key.dispatch.lane()
        && pending
            .snapshot
            .shared_resume
            .lease_snapshot(pending.snapshot.client)
            .is_some_and(|page| {
                page.matches(nt_user_callback::SharedPageLeaseIdentity {
                    dispatch: pending.snapshot.dispatch,
                    client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
                })
            })
}

/// The source transport is still live until its one-shot semantic retirement. These checks
/// must not be repeated after retirement when the stored page receipt is consumed.
unsafe fn exact_live_source(pending: win32k_glue::PendingServiceWaitDispatch, key: Key) -> bool {
    use crate::spawn_hosts::shared_ingress::owner::runtime;
    exact_wait(pending, key)
        && runtime::channel_route(&pending.snapshot.channel)
            .ok()
            .flatten()
            == Some(key.route)
        && runtime::dispatch(key.route).ok() == Some(key.dispatch)
        && runtime::current_reply(key.route).ok() == Some(key.reply)
}

pub(crate) unsafe fn restored_page_is_current(
    pending: win32k_glue::PendingServiceWaitDispatch,
) -> bool {
    let win32k_glue::DirectSourcePageRestore::Applied(key) = pending.direct_page_restore else {
        return false;
    };
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: pending.snapshot.dispatch,
        client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
    };
    exact_wait(pending, key)
        && crate::win32k_shared_page_authority::current_holder()
            == nt_user_callback::SharedPageCurrentHolder::Active(identity)
}

/// Return the exact retained frame's owner and full page without trusting the physical header
/// or a source Reply number alone. No mutable borrow survives the native page operation.
unsafe fn selected_wait(
    key: Key,
) -> Option<(
    nt_component_suspension::SuspensionOwner,
    win32k_glue::PendingServiceWaitDispatch,
)> {
    let lane = key.dispatch.lane();
    let suspension = nt_component_suspension::SuspensionKey::service_wait(key.token);
    let frame = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frame(lane, suspension)
        .ok()
        .flatten()?;
    if !matches!(
        &frame.phase,
        nt_component_suspension::SuspensionPhase::Waiting
            | nt_component_suspension::SuspensionPhase::Selected { .. }
    ) {
        return None;
    }
    let ComponentNativeContinuation::Hosted(hosted) = frame.continuation else {
        return None;
    };
    let PendingComponentDispatch::ServiceWait(pending) = hosted.pending else {
        return None;
    };
    if !hosted.return_target.can_resume()
        || !exact_live_source(pending, key)
        || service_wait_expected_owner(pending) != Some(frame.owner)
        || !matches!(
            pending.direct_page_restore,
            win32k_glue::DirectSourcePageRestore::None
        )
    {
        return None;
    }
    Some((frame.owner, pending))
}

unsafe fn transition_state(
    key: Key,
    owner: nt_component_suspension::SuspensionOwner,
    from: win32k_glue::DirectSourcePageRestore,
    to: win32k_glue::DirectSourcePageRestore,
) -> bool {
    let continuation = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
        .continuation_mut(
            key.dispatch.lane(),
            nt_component_suspension::SuspensionKey::service_wait(key.token),
            owner,
        )
        .ok()
        .flatten();
    let Some(continuation) = continuation else {
        return false;
    };
    let Some(hosted) = continuation.hosted_mut() else {
        return false;
    };
    let PendingComponentDispatch::ServiceWait(pending) = &mut hosted.pending else {
        return false;
    };
    if !exact_live_source(*pending, key) || pending.direct_page_restore != from {
        return false;
    }
    pending.direct_page_restore = to;
    true
}

/// Consume the source child's move-only validated receipt only after an exact physical restore.
/// The caller retains it and its completed Work on Busy; uncertainty fences both owners.
pub(crate) unsafe fn settle_direct_source_ioctl_terminal(
    settled: crate::driver_launch::hosted_kernel_win32k_source_ioctl::SettledIoctlTerminal,
) -> DirectSourcePageHandoff {
    use win32k_glue::{DirectSourcePageRestore as State, SharedResumeSelection};
    use DirectSourcePageHandoff::{Applied, Fenced, Retry};
    let key = settled.key();
    let Some((owner, pending)) = selected_wait(key) else {
        return Fenced(settled);
    };
    if !transition_state(key, owner, State::None, State::InFlight(key)) {
        return Fenced(settled);
    }

    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: pending.snapshot.dispatch,
        client: win32k_glue::shared_page_client_identity(pending.snapshot.client),
    };
    let Some(expected) = pending
        .snapshot
        .shared_resume
        .lease_snapshot(pending.snapshot.client)
    else {
        return Fenced(settled);
    };
    let claim = match crate::win32k_shared_page_authority::claim_parked_page(identity, expected) {
        Ok(claim) => claim,
        Err(crate::win32k_shared_page_authority::ParkedPageClaimRefusal::Busy) => {
            if transition_state(key, owner, State::InFlight(key), State::None) {
                return Retry(settled);
            }
            return Fenced(settled);
        }
        Err(_) => return Fenced(settled),
    };
    let effect = win32k_glue::select_and_restore_claimed_page_snapshot(
        pending.snapshot.shared_resume,
        pending.snapshot.dispatch,
        pending.snapshot.client,
        &claim,
    );
    match effect {
        SharedResumeSelection::Applied => {
            if transition_state(key, owner, State::InFlight(key), State::Applied(key)) {
                Applied
            } else {
                crate::win32k_shared_page_authority::fence_page_claim(claim);
                Fenced(settled)
            }
        }
        SharedResumeSelection::RefusedNoEffect => {
            if let Err((_, claim)) = claim.return_no_effect() {
                crate::win32k_shared_page_authority::fence_page_claim(claim);
                return Fenced(settled);
            }
            if transition_state(key, owner, State::InFlight(key), State::None) {
                return Retry(settled);
            }
            Fenced(settled)
        }
        SharedResumeSelection::Indeterminate { .. } => {
            crate::win32k_shared_page_authority::fence_page_claim(claim);
            Fenced(settled)
        }
    }
}
