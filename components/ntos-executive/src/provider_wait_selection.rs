//! Caller-aware, memory-local publication before the dispatcher arbiter consumes readiness.

use super::*;
use nt_component_suspension::{LaneHandle, SuspensionCaller};
use nt_provider_wait::ProviderDispatcherWaitCompletion;
use nt_user_host::provider_wait_selection::{select_provider_wait, ProviderWaitSelectionError};

pub(super) unsafe fn publish(
    completion: ProviderDispatcherWaitCompletion,
    boost: Option<nt_process::WakeBoost>,
) -> Result<LaneHandle, ProviderWaitSelectionError<u32>> {
    let selected = select_provider_wait(
        &mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS),
        completion,
        |lane, continuation, completion| {
            const INVALID_HANDLE: u32 = 0xC000_0008;
            let mut boost = boost;
            match (completion.owner.caller, continuation) {
                (SuspensionCaller::Hosted(client), ComponentNativeContinuation::Hosted(hosted)) => {
                    if matches!(hosted.destination, HostedContinuationDestination::InitialThread(_)) {
                        print_str(b"[initial-provider-wait] stage=select wait/status/pi/tid=");
                        print_u64(completion.wait_id);
                        print_str(b"/"); print_hex_u64(completion.status as u32 as u64);
                        print_str(b"/"); print_u64(client.client_pi as u64);
                        print_str(b"/"); print_u64(client.client_tid);
                        print_str(b"\n");
                    }
                    let PendingComponentDispatch::Provider(pending) = &hosted.pending else {
                        return Err(INVALID_HANDLE);
                    };
                    let request = pending.request.validate().map_err(|_| INVALID_HANDLE)?;
                    boost = boost.or_else(|| Some(of_wait(&request, completion.status)));
                    if request.owner != completion.owner
                        || request.wait_id != completion.wait_id
                        || pending.dispatch.lane != lane
                        || pending.dispatch.dispatch_id != completion.owner.dispatch_id
                        || pending.client.pi != client.client_pi
                        || pending.client.generation != client.client_generation
                        || pending.client.tid != client.client_tid
                        || pending.client.badge != client.client_badge
                    {
                        return Err(INVALID_HANDLE);
                    }
                }
                (
                    SuspensionCaller::Kernel { lane: owner_lane },
                    ComponentNativeContinuation::Kernel(capture),
                ) => {
                    if owner_lane != lane
                        || capture.caller().owner() != completion.owner
                        || capture.key() != provider_wait_key(completion.wait_id)
                    {
                        return Err(INVALID_HANDLE);
                    }
                }
                _ => return Err(INVALID_HANDLE),
            }
            // Provider status is caller-neutral. The retained typed continuation, not a
            // fabricated hosted return target, determines the eventual execution/delivery path.
            Ok(ComponentSuspensionCompletion::provider_wake(completion.status, boost))
        },
    );
    selected
}

/// The boost of a wait that a scan ended: that of the object which satisfied it, and none for a
/// time-out.
fn of_wait(
    request: &nt_provider_wait::ValidatedProviderWait<'_>, status: i32,
) -> nt_process::WakeBoost {
    use nt_provider_wait::ProviderWaitObjectType as Type;
    let object = usize::try_from(status).ok().and_then(|slot| request.objects.get(slot));
    let dispatcher = object.is_some_and(|object|
        [Type::Event, Type::Semaphore, Type::Mutant].iter()
            .any(|kind| object.object_type == *kind as u32));
    nt_process::WakeBoost::Increment(if dispatcher {
        crate::wake_boost::DISPATCHER_INCREMENT
    } else {
        crate::wake_boost::NO_INCREMENT
    })
}
