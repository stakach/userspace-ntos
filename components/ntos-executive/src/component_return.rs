//! Hosted return-target retirement, independent of provider execution and terminal delivery.

use super::*;
use nt_user_host::hosted_return_target::{RetirementEffect, RetirementOutcome};

static RETIREMENT_FAILURES: AtomicU64 = AtomicU64::new(0);

fn report_retained(
    lane: nt_component_suspension::LaneHandle,
    cap: u64,
    effect: RetirementEffect,
    outcome: RetirementOutcome,
) {
    let (status, uncertain) = match outcome {
        RetirementOutcome::Acknowledged => return,
        RetirementOutcome::NoEffects(status) => (status, false),
        RetirementOutcome::Indeterminate(status) => (status, true),
    };
    if RETIREMENT_FAILURES.fetch_add(1, Ordering::Relaxed) >= 16 {
        return;
    }
    print_str(b"[component-return] retirement retained lane=");
    print_u64(lane.index as u64);
    print_str(b" cap=");
    print_u64(cap);
    print_str(b" effect=");
    print_str(match effect {
        RetirementEffect::Delete => b"delete",
        RetirementEffect::Retype => b"retype",
        RetirementEffect::ReleasePool => b"pool-release",
    });
    print_str(b" uncertain=");
    print_u64(uncertain as u64);
    print_str(b" status=0x");
    print_hex(status);
    print_str(b"\n");
}

fn invocation_outcome(effect: RetirementEffect, status: u64) -> RetirementOutcome {
    match status {
        0 => RetirementOutcome::Acknowledged,
        // These exact Reply operations validate before mutation. Delete's MAX is the root's
        // pinned-slot refusal before entry; unknown transport results cannot authorize replay.
        1..=10 => RetirementOutcome::NoEffects(status as u32),
        u64::MAX if effect == RetirementEffect::Delete => {
            RetirementOutcome::NoEffects(nt_fs::STATUS_INVALID_HANDLE)
        }
        _ => RetirementOutcome::Indeterminate(nt_status::NtStatus::UNSUCCESSFUL.raw() as u32),
    }
}

unsafe fn invoke(effect: RetirementEffect, cap: u64) -> RetirementOutcome {
    let slot = match parked_reply::validate_saved(cap) {
        Ok(slot) => slot,
        Err(status) => return RetirementOutcome::NoEffects(status),
    };
    if spawn_hosts::shared_ingress::owner::runtime::owns_hosted_reply(cap) {
        return invoke_at_ingress(effect, cap);
    }
    match effect {
        RetirementEffect::Delete => invocation_outcome(effect, cnode_delete_r(cap)),
        RetirementEffect::Retype => invocation_outcome(
            effect,
            untyped_retype_r(CAP_INIT_UNTYPED, OBJ_REPLY, 0, 1, cap),
        ),
        RetirementEffect::ReleasePool => {
            // No callout separates this checked local publication from its frame receipt.
            if wait_reply_pool_mark_free(slot) {
                RetirementOutcome::Acknowledged
            } else {
                RetirementOutcome::Indeterminate(
                    nt_status::NtStatus::UNSUCCESSFUL.raw() as u32,
                )
            }
        }
    }
}

/// The shared ingress owns the Reply of a hosted call. It cancels the call, keeps the capability
/// for its own reuse and frees the pool slot itself. Each refusal leaves the call as it was.
unsafe fn invoke_at_ingress(effect: RetirementEffect, cap: u64) -> RetirementOutcome {
    use spawn_hosts::shared_ingress::owner::runtime;
    let result = match effect {
        RetirementEffect::Delete => parked_reply::revoke(cap),
        RetirementEffect::Retype => runtime::hosted_reply_cancelled(cap)
            .then_some(()).ok_or(nt_fs::STATUS_INVALID_HANDLE),
        RetirementEffect::ReleasePool => runtime::release_hosted_reply(cap)
            .map_err(|_| nt_fs::STATUS_INVALID_HANDLE),
    };
    match result {
        Ok(()) => RetirementOutcome::Acknowledged,
        Err(status) => RetirementOutcome::NoEffects(status),
    }
}

pub(super) unsafe fn prepare_abandoned_replies(
    scope: nt_component_suspension::SuspensionScope,
) -> bool {
    prepare_abandoned_matching(|owner, _| scope.matches(owner))
}

#[derive(Clone, Copy)]
pub(super) enum InitialSourceScope {
    Thread(crate::exec_handler::initial_thread_creation::Binding),
    Process { pi: usize, process: nt_user_host::process_identity::ProcessIdentity },
}

pub(super) unsafe fn prepare_abandoned_initial_source_replies(scope: InitialSourceScope) -> bool {
    prepare_abandoned_matching(|_, continuation| {
        let ComponentNativeContinuation::Hosted(hosted) = continuation else { return false; };
        let HostedContinuationDestination::InitialThread(origin) = hosted.destination else {
            return false;
        };
        let source = origin.source();
        match scope {
            InitialSourceScope::Thread(binding) => source == binding,
            InitialSourceScope::Process { pi, process } =>
                source.pi == pi && source.process == process,
        }
    })
}

unsafe fn prepare_abandoned_matching(
    matches: impl Fn(nt_component_suspension::SuspensionOwner, ComponentNativeContinuation) -> bool + Copy,
) -> bool {
    // Kernel activations own a different return recipient. Keep them visible to scope
    // quiescence; they cannot be retired through hosted Reply teardown.
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frames()
        .any(|(_, frame)| {
            matches(frame.owner, frame.continuation)
                && matches!(frame.continuation, ComponentNativeContinuation::Kernel(_))
        })
    {
        return false;
    }
    // A terminal stage owns its reply through delivery ACK. It cannot be torn down here.
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .next_terminal_if(|_, terminal| matches(terminal.frame.owner, terminal.frame.continuation))
        .is_some() {
        return false;
    }
    // Entered provider execution still uses its captured return target. Defer teardown until it
    // yields or returns rather than replacing that target underneath the running pump.
    if (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .frames()
        .any(|(_, frame)| {
            matches(frame.owner, frame.continuation)
                && matches!(
                    frame.phase,
                    nt_component_suspension::SuspensionPhase::Resuming { .. }
                )
        })
    {
        return false;
    }
    // Publish sticky intent for the whole scope before the first fallible capability operation.
    loop {
        let target = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .frames()
            .find(|(_, frame)| {
                matches(frame.owner, frame.continuation)
                    && frame
                        .continuation
                        .hosted()
                        .is_some_and(|hosted| hosted.return_target.delivery().is_some())
            })
            .map(|(lane, frame)| (lane, frame.key, frame.owner));
        let Some((lane, key, owner)) = target else {
            break;
        };
        let continuation = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
            .continuation_mut(lane, key, owner)
            .ok()
            .flatten()
            .expect("hosted return abandonment lost its frame");
        let Some(hosted) = continuation.hosted_mut() else {
            return false;
        };
        hosted.return_target.request_abandonment();
    }
    loop {
        let target = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
            .frames()
            .find(|(_, frame)| {
                matches(frame.owner, frame.continuation)
                    && frame
                        .continuation
                        .hosted()
                        .is_some_and(|hosted| !hosted.return_target.is_abandoned())
            })
            .map(|(lane, frame)| (lane, frame.key, frame.owner));
        let Some((lane, key, owner)) = target else {
            return true;
        };
        let mut attempt = {
            let continuation = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .continuation_mut(lane, key, owner)
                .ok()
                .flatten()
                .expect("hosted return retirement lost its frame");
            let Some(hosted) = continuation.hosted_mut() else {
                return false;
            };
            let Ok(attempt) = hosted.return_target.begin_retirement() else {
                return false;
            };
            attempt
        };
        let outcome = invoke(attempt.effect(), attempt.reply_cap());
        let abandoned = {
            let continuation = (&mut *core::ptr::addr_of_mut!(COMPONENT_SUSPENSIONS))
                .continuation_mut(lane, key, owner)
                .ok()
                .flatten()
                .expect("entered hosted return retirement lost its frame");
            let Some(hosted) = continuation.hosted_mut() else {
                return false;
            };
            hosted
                .return_target
                .record_retirement(&mut attempt, outcome)
                .expect("hosted return retirement lost its exact effect receipt");
            hosted.return_target.is_abandoned()
        };
        if abandoned {
            PROVIDER_WAIT_NATIVE_REPLIES_ABANDONED.fetch_add(1, Ordering::Relaxed);
        }
        if outcome != RetirementOutcome::Acknowledged {
            report_retained(lane, attempt.reply_cap(), attempt.effect(), outcome);
            return false;
        }
    }
}
