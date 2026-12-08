//! Receive-only GUI continuations retain the original physical invocation and child settlement.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;

#[derive(Clone, Copy)]
pub(crate) enum ReceiveFaultCapture {
    Resident(crate::exec_handler::private_residency::ResidentReadFaultCapture),
    StackGuard(StackGuardFaultCapture),
    NativeImage(NativeImageFaultCapture),
}

/// Deny-only observation of a child's image page fault. The root owner must recheck this mapping
/// and resolve the exact live image view before any page installation or writecopy promotion.
#[derive(Clone, Copy)]
pub(crate) struct NativeImageFaultCapture {
    pub(crate) child: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    pub(crate) page: u64,
    pub(crate) access: nt_address_space::FaultAccess,
    pub(crate) observation: nt_address_space::ImageFaultObservation,
    pub(crate) information: nt_address_space::VmBasicInformation,
}

pub(crate) unsafe fn native_image_fault_candidate(
    child: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    registers: [u64; 4],
) -> Option<NativeImageFaultCapture> {
    if !child.process.is_valid()
        || child.tcb <= 1
        || child.tid == 0
        || registers[2] != 0
    {
        return None;
    }
    let page = registers[1] & !(nt_address_space::PAGE_SIZE - 1);
    if hosted_thread_memory_access(child.pi as u64, page, nt_address_space::PAGE_SIZE).is_err() {
        return None;
    }
    let information = process_committed_mapping_basic_information(child.pi as u64, page)?;
    if information.type_ != nt_address_space::MEM_IMAGE
        || information.state != nt_address_space::MEM_COMMIT
        || information.protect & nt_address_space::PAGE_GUARD != 0
    {
        return None;
    }
    let (access, observation) = nt_address_space::x86_user_image_receive_fault(
        registers[3], information.protect,
    )?;
    if nt_address_space::image_view_fault_access_status(information.protect, access).is_err() {
        return None;
    }
    Some(NativeImageFaultCapture { child, page, access, observation, information })
}

/// Read-only pump hint. The root owner rechecks the VAD, thread, and stack geometry.
#[derive(Clone, Copy)]
pub(crate) struct StackGuardFaultCapture {
    pub(crate) child: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    pub(crate) address: u64,
    pub(crate) error_code: u64,
    pub(crate) allocation_base: u64,
    pub(crate) protection: u32,
}

pub(crate) unsafe fn stack_guard_fault_candidate(
    child: nt_user_host::thread_binding::ThreadBinding<HostedThreadRole>,
    registers: [u64; 4],
) -> Option<StackGuardFaultCapture> {
    if !child.process.is_valid()
        || child.tcb <= 1
        || child.tid == 0
        || registers[2] != 0
        || registers[3] & 0x5 != 0x5
        || registers[3] & 0x10 != 0
    {
        return None;
    }
    let address = registers[1];
    let page = address & !(nt_address_space::PAGE_SIZE - 1);
    let (allocation_base, stack_base) =
        crate::hosted_thread_runtime::hosted_thread_user_stack_for_binding(child)?;
    if page < allocation_base || page >= stack_base {
        return None;
    }
    let map = process_vm_region_map(child.pi)?;
    let extent = map.extent_at(page)?;
    if extent.type_ != nt_address_space::MEM_PRIVATE
        || extent.state != nt_address_space::VmExtentState::Committed
        || extent.allocation_base != allocation_base
    {
        return None;
    }
    let protection = map.protection_at(page)?;
    if protection & nt_address_space::PAGE_GUARD == 0
        || nt_address_space::private_guard_page_fault_plan(
            protection,
            crate::service_sec_image::vm_fault_access_from_x86_error(registers[3]),
        )
        .is_none()
    {
        return None;
    }
    Some(StackGuardFaultCapture {
        child,
        address,
        error_code: registers[3],
        allocation_base,
        protection,
    })
}

pub(crate) enum ReceivePumpCompletion {
    Restored(ProviderWaitPumpCompletion, crate::service_sec_image::GuiCallbackTransfer),
    Reparked(PendingReceiveDispatch),
    ServiceReparked(PendingServiceWaitDispatch),
    CaptureRefused(PendingReceiveDispatch, crate::spawn_hosts::PumpResult, crate::spawn_hosts::PumpChannel,
        crate::service_sec_image::GuiCallbackTransfer),
    /// A pause whose owner is not implemented yet (#676, #628), retained raw.
    PauseRetained(nt_user_host::pump_pause::ResumePumpPause, crate::spawn_hosts::PumpResult,
        crate::spawn_hosts::PumpChannel, crate::service_sec_image::GuiCallbackTransfer),
    /// #671: an ordinary GUI copyout whose page is still unsettled; the GUI owner captures it.
    GuiCopyoutPending(crate::spawn_hosts::PumpResult, crate::spawn_hosts::PumpChannel,
        crate::service_sec_image::GuiCallbackTransfer),
    Deferred(runtime::ReceiveSettlementBoundary),
    /// Physical parent or page restoration has an uncertain effect; exact owners remain fenced.
    Fenced,
}

pub(crate) enum ServiceWaitPumpCompletion {
    /// An ordinary GUI copyout with its page still active, for the GUI copyout owner.
    GuiCopyoutPending(crate::spawn_hosts::PumpResult, crate::spawn_hosts::PumpChannel),
    Restored(ProviderWaitPumpCompletion),
    ServiceReparked(PendingServiceWaitDispatch),
    ReceiveReparked(PendingReceiveDispatch),
    CaptureRefused(PendingServiceWaitDispatch, crate::spawn_hosts::PumpResult, crate::spawn_hosts::PumpChannel),
    /// A pause whose owner is not implemented yet (#676, #628), retained raw.
    PauseRetained(nt_user_host::pump_pause::ResumePumpPause, crate::spawn_hosts::PumpResult,
        crate::spawn_hosts::PumpChannel),
    /// The continuation's authority was refused before anything reached the provider.
    ResumeRefused(i32),
    /// A direct source child or physical restore has an uncertain effect. Keep both owners.
    Fenced,
}

#[derive(Clone, Copy)]
pub(crate) enum RootMaintenancePumpCompletion {
    Restored(ProviderWaitPumpCompletion),
    /// The receive returned after a service intercepted its adopted Reply. The complete
    /// returned pump remains owned while that exact service parent settles.
    NestedServiceTail(SuspendedPumpSnapshot),
    /// The ready GUI Reply belongs to this exact root owner. Its page stays active until a
    /// claimed physical Reply returns or is fenced; the owner cannot park it meanwhile.
    GuiCopyoutReply(SuspendedPumpSnapshot),
    /// The GUI service refused before entering its copyout effect. The same pump and Reply
    /// remain owned while this root row retries only the pending capture.
    GuiCopyoutPending(SuspendedPumpSnapshot),
    ServiceReparked(PendingServiceWaitDispatch),
    ReceiveReparked(PendingReceiveDispatch),
    MaintenanceReparked(PendingRootMaintenanceDispatch),
    /// An entered receive returned a shape with no authenticated transfer path. Keep its raw
    /// pump and adopted Reply for quarantine instead of reducing a nested owner to a status.
    Unclassified(SuspendedPumpSnapshot),
    CaptureRefused(PendingRootMaintenanceDispatch, crate::spawn_hosts::PumpResult, crate::spawn_hosts::PumpChannel),
    RetainedFailure(u32),
}

/// The returned receive half owns the canonical Reply after any authenticated interim Call.
/// Its completion and Reply receipt must be retained together before a pure lane transition.
#[derive(Clone, Copy)]
pub(crate) struct RootMaintenancePumpReturn {
    pub(crate) completion: RootMaintenancePumpCompletion,
    pub(crate) reply_cap: u64,
}

#[derive(Clone, Copy)]
pub(crate) enum RootIngressUnwindPumpCompletion {
    Restored(ProviderWaitPumpCompletion),
    ReceiveReparked(PendingReceiveDispatch),
    ServiceReparked(PendingServiceWaitDispatch),
    MaintenanceReparked(PendingRootMaintenanceDispatch),
}

#[derive(Clone, Copy)]
pub(crate) enum NestedRestorePumpCompletion {
    Restored(ProviderWaitPumpCompletion),
    NestedReparked(PendingNestedRestoreDispatch),
    ReceiveReparked(PendingReceiveDispatch),
    ServiceReparked(PendingServiceWaitDispatch),
    MaintenanceReparked(PendingRootMaintenanceDispatch),
    RetainedFailure(u32),
}

/// Classify a real returned receive half exactly once. Output capture and callback-stack
/// completion may have native or shared-memory effects; the outer owner records entry before
/// calling this and retains the returned value for any pure transfer retry.
#[inline(never)]
pub(crate) unsafe fn settle_nested_restore_result(
    pending: &PendingNestedRestoreDispatch,
) -> NestedRestorePumpCompletion {
    use nt_component_suspension::{classify_nested_receive_yield,
        NestedReceiveDisposition as YieldDisposition, NestedReceiveYields};
    let (snapshot, pump) = (&pending.snapshot, &pending.snapshot.pump);
    let receive_yield = pump.receive_yield();
    let first = classify_nested_receive_yield(NestedReceiveYields {
        status: pump.status as u32,
        completed: pump.completed,
        capture_refused: pump.provider_wait_capture_refusal.is_some(),
        nested: pump.nested_restore_yield.is_some()
            || pump.nested_restore_quarantined.is_some(),
        receive: receive_yield.is_some(),
        service_wait: pump.service_wait_yield.is_some(),
        maintenance: pump.maintenance_yield.is_some(),
    });
    match first {
        YieldDisposition::CaptureRefused => {
            // The nested owner still retains the complete returned snapshot and bound Reply.
            return NestedRestorePumpCompletion::RetainedFailure(
                nt_process::STATUS_INVALID_PARAMETER);
        }
        YieldDisposition::Nested => return NestedRestorePumpCompletion::NestedReparked(*pending),
        YieldDisposition::Receive => {
            let Some(yielded) = receive_yield else {
                return NestedRestorePumpCompletion::RetainedFailure(
                    nt_process::STATUS_INVALID_PARAMETER);
            };
            return NestedRestorePumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    shared_resume: yielded.shared_resume,
                    ..*snapshot
                },
            });
        }
        YieldDisposition::ServiceWait => {
            let Some(yielded) = pump.service_wait_yield else {
                return NestedRestorePumpCompletion::RetainedFailure(
                    nt_process::STATUS_INVALID_PARAMETER);
            };
            return NestedRestorePumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: *snapshot,
            });
        }
        YieldDisposition::Maintenance => {
            let Some(yielded) = pump.maintenance_yield else {
                return NestedRestorePumpCompletion::RetainedFailure(
                    nt_process::STATUS_INVALID_PARAMETER);
            };
            return NestedRestorePumpCompletion::MaintenanceReparked(
                PendingRootMaintenanceDispatch {
                    yielded,
                    snapshot: SuspendedPumpSnapshot { callback_token: None, ..*snapshot },
                });
        }
        YieldDisposition::Conflicting => {
            // More than one reported yield cannot claim the returned Reply.
            return NestedRestorePumpCompletion::RetainedFailure(pump.status as u32);
        }
        YieldDisposition::Settle => {}
    }
    settle_restored_nested_pump(pending)
}

/// Settle a nested receive half that yielded nothing: capture its dispatch return once.
#[inline(never)]
unsafe fn settle_restored_nested_pump(
    pending: &PendingNestedRestoreDispatch,
) -> NestedRestorePumpCompletion {
    let snapshot = &pending.snapshot;
    let mut pump = snapshot.pump;
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt,
        snapshot.dispatch.dispatch_id,
        snapshot.dispatch.ssn,
        pump.result,
        pump.completed,
    );
    retire_win32k_on_wall(&pump);
    let result = if let Some(request) = pump.provider_wait_request {
        ProviderWaitPumpCompletion::Reparked(PendingProviderWaitDispatch {
            request,
            dispatch: snapshot.dispatch,
            client: snapshot.client,
            shared_resume: try_capture_exact_shared_resume_snapshot(snapshot.dispatch, snapshot.client),
            nested_user_callback: pending.origin.nested_user_callback,
            arg_snapshot_len: snapshot.arg_snapshot_len,
            arg_snapshot: snapshot.arg_snapshot,
        })
    } else if pump.lpc_wait_suspended {
        capture_lpc_wait_repark(
            snapshot.dispatch, snapshot.client, pending.origin.nested_user_callback,
            snapshot.arg_snapshot_len, snapshot.arg_snapshot,
        ).map(ProviderWaitPumpCompletion::LpcReparked)
            .unwrap_or(ProviderWaitPumpCompletion::Failed(nt_process::STATUS_UNSUCCESSFUL as i32))
    } else if pump.callback_suspended {
        ProviderWaitPumpCompletion::UserCallbackSuspended
    } else if pump.completed {
        return NestedRestorePumpCompletion::Restored(complete_resumed_dispatch(
            snapshot.dispatch, snapshot.client, pending.origin.nested_user_callback,
            snapshot.arg_snapshot_len, snapshot.arg_snapshot, pump,
        ));
    } else {
        return NestedRestorePumpCompletion::RetainedFailure(pump.status as u32);
    };
    NestedRestorePumpCompletion::Restored(result)
}

/// Resume the already-entered receive half after the independent nested parent owner has
/// acknowledged its physical restore. A refusal occurs before receiving another native message;
/// the outer frame keeps the same snapshot and must retry only this function.
pub(crate) unsafe fn resume_suspended_nested_restore_receive(
    pending: PendingNestedRestoreDispatch,
) -> Result<crate::spawn_hosts::PumpResult, u32> {
    if !select_and_restore_shared_resume_snapshot(
        pending.snapshot.shared_resume,
        pending.snapshot.dispatch,
        pending.snapshot.client,
    ).1
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), pending.snapshot.dispatch,
    );
    let result = crate::spawn_hosts::component_pump_continue_nested_restore_receive(
        &pending.snapshot.channel, &pending.snapshot.pump,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    if let Ok(pump) = &result {
        // A GUI copyout Reply is still bound. Its row must retain and adjudicate that Reply
        // before page settlement may park this publication or a child may replace it.
        if pump.gui_copyout_reply.is_some() || pump.gui_copyout_pending.is_some() {
            return result;
        }
        settle_pump_page(pending.snapshot.dispatch, pending.snapshot.client, pump,
            b"nested-restore-resume");
    }
    result
}

/// Retry a nested GUI packet only with its original dispatch selected. The provider poll
/// owner is derived from this active dispatch, so the saved Reply and packet generation alone
/// cannot authorize copyout while a different nested frame occupies the shared page.
pub(crate) unsafe fn resume_nested_gui_copyout_capture(
    pending: PendingNestedRestoreDispatch,
    pump: &mut crate::spawn_hosts::PumpResult,
    effect_entered: &mut bool,
) -> Result<bool, u32> {
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), pending.snapshot.dispatch,
    );
    let result = crate::spawn_hosts::resume_gui_copyout_capture(
        &pending.snapshot.channel, pump, effect_entered,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    result
}

/// Complete one root-retained GUI copyout Reply only while the exact parent publication is
/// physically present and the shared-page authority still names that parent as active.
pub(crate) unsafe fn resume_nested_gui_copyout_reply(
    pending: PendingNestedRestoreDispatch,
    pump: crate::spawn_hosts::PumpResult,
    claim: crate::spawn_hosts::GuiCopyoutReplyClaim,
) -> Result<crate::spawn_hosts::PumpResult, u32> {
    let dispatch = pending.snapshot.dispatch;
    let client = pending.snapshot.client;
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch, client: shared_page_client_identity(client),
    };
    let Some(reply) = pump.gui_copyout_reply.filter(|reply|
        reply.matches_channel(&pending.snapshot.channel)) else {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    };
    let physical = try_capture_exact_shared_resume_snapshot(dispatch, client)
        .and_then(|snapshot| snapshot.lease_snapshot(client));
    if crate::win32k_shared_page_authority::admit_exact_reply(
        identity, physical.as_ref(), reply,
    ).is_err() {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), dispatch);
    let result = crate::spawn_hosts::component_pump_continue_claimed_gui_copyout_reply(
        &pending.snapshot.channel, &pump, claim, true,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    if let Ok(next) = &result {
        if next.gui_copyout_reply.is_none() && next.gui_copyout_pending.is_none() {
            settle_pump_page(dispatch, client, next, b"nested-gui-copyout-reply");
        }
    }
    result
}

/// The root maintenance row has already retained this pump and marked its one-use GUI Reply
/// in flight. Page admission is still pre-effect; an absent or foreign page leaves the Reply
/// untouched but fences this impossible active-page return. An entered error is uncertain.
pub(crate) unsafe fn resume_root_maintenance_gui_copyout_reply(
    snapshot: SuspendedPumpSnapshot,
    claim: crate::spawn_hosts::GuiCopyoutReplyClaim,
) -> Result<crate::spawn_hosts::PumpResult, RootGuiReplyError> {
    let dispatch = snapshot.dispatch;
    let client = snapshot.client;
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch, client: shared_page_client_identity(client),
    };
    let Some(reply) = snapshot.pump.gui_copyout_reply.filter(|reply|
        reply.matches_channel(&snapshot.channel)) else {
        return Err(RootGuiReplyError::ForeignPage);
    };
    let physical = try_capture_exact_shared_resume_snapshot(dispatch, client)
        .and_then(|page| page.lease_snapshot(client));
    if crate::win32k_shared_page_authority::admit_exact_reply(
        identity, physical.as_ref(), reply,
    ).is_err() || physical != snapshot.shared_resume.lease_snapshot(client) {
        return Err(RootGuiReplyError::ForeignPage);
    }
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), dispatch);
    let result = crate::spawn_hosts::component_pump_continue_claimed_gui_copyout_reply(
        &snapshot.channel, &snapshot.pump, claim, true,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    result.map_err(|_| RootGuiReplyError::Uncertain)
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RootGuiReplyError { ForeignPage, Uncertain }

/// Retry only the GUI capture that previously returned BusyNoEffect. The root row owns its
/// pump and Reply before this service enters; a foreign physical page cannot authorize it.
pub(crate) unsafe fn resume_root_maintenance_gui_copyout_capture(
    snapshot: SuspendedPumpSnapshot,
) -> Result<Option<crate::spawn_hosts::PumpResult>, RootGuiCaptureError> {
    let identity = nt_user_callback::SharedPageLeaseIdentity {
        dispatch: snapshot.dispatch,
        client: shared_page_client_identity(snapshot.client),
    };
    let physical = try_capture_exact_shared_resume_snapshot(
        snapshot.dispatch, snapshot.client,
    ).and_then(|page| page.lease_snapshot(snapshot.client));
    let saved = snapshot.shared_resume.lease_snapshot(snapshot.client);
    if crate::win32k_shared_page_authority::current_holder()
            != nt_user_callback::SharedPageCurrentHolder::Active(identity)
        || !physical.is_some_and(|physical| Some(physical) == saved)
    { return Err(RootGuiCaptureError::ForeignPage); }
    let mut pump = snapshot.pump;
    let mut effect_entered = false;
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), snapshot.dispatch);
    let result = crate::spawn_hosts::resume_gui_copyout_capture(
        &snapshot.channel, &mut pump, &mut effect_entered,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    match result {
        Ok(false) if !effect_entered => Ok(None),
        Ok(true) => Ok(Some(pump)),
        Err(_) if effect_entered => Err(RootGuiCaptureError::Uncertain),
        _ => Err(RootGuiCaptureError::ForeignPage),
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum RootGuiCaptureError { ForeignPage, Uncertain }

static RECEIVE_PHASE_TRACES: AtomicU64 = AtomicU64::new(0);
static RECEIVE_FAILURE_TRACES: AtomicU64 = AtomicU64::new(0);

unsafe fn trace_receive_failure(
    stage: &'static [u8],
    error: runtime::Error,
    channel: &crate::spawn_hosts::PumpChannel,
    route: Option<nt_component_suspension::peer_registry::PeerRoute>,
) -> runtime::Error {
    if RECEIVE_FAILURE_TRACES.fetch_add(1, Ordering::Relaxed) >= 24 {
        return error;
    }
    let snapshot = runtime::hold_snapshot();
    let active = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let provider = crate::current_win32k_provider_domain();
    let registered = (&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY))
        .dispatch(active.dispatch_id);
    print_str(b"[receive-yield-failure] stage=");
    print_str(stage);
    print_str(b" error=");
    print_str(match &error {
        runtime::Error::PhysicalIdentity => b"physical",
        runtime::Error::Admission => b"admission",
        runtime::Error::Capacity => b"capacity",
        runtime::Error::Receive => b"receive",
        _ => b"other",
    });
    print_str(b" channel=");
    print_u64(channel.tcb);
    print_str(b"/");
    print_u64(channel.pml4);
    print_str(b"/");
    print_u64(channel.fault_ep);
    print_str(b" client=");
    print_u64(channel.client_pi);
    print_str(b"/");
    print_u64(channel.client_generation);
    print_str(b" active=");
    print_u64(u64::from(active.lane.index));
    print_str(b"/");
    print_u64(active.lane.generation);
    print_str(b"/");
    print_u64(active.dispatch_id);
    print_str(b" registered=");
    print_u64(registered.is_some() as u64);
    print_str(b" caller-match=");
    print_u64(registered.is_some_and(|client| client.logical_caller == channel.logical_caller) as u64);
    print_str(b" registered-client=");
    print_u64(registered.map_or(0, |client| client.tcb));
    print_str(b"/");
    print_u64(registered.map_or(0, |client| client.generation));
    print_str(b" route=");
    print_u64(route.map_or(0, |route| route.badge()));
    print_str(b"/");
    print_u64(route.map_or(0, |route| u64::from(route.identity().lane.index)));
    print_str(b"/");
    print_u64(route.map_or(0, |route| route.identity().lane.generation));
    print_str(b" provider=");
    print_u64(provider.map_or(0, |provider| provider.domain));
    print_str(b"/");
    print_u64(provider.map_or(0, |provider| provider.generation));
    if let Some(running) = snapshot.running {
        print_str(b" running=");
        print_u64(u64::from(running.lane.index));
        print_str(b"/");
        print_u64(running.lane.generation);
        print_str(b"/");
        print_u64(running.dispatch.map_or(0, |dispatch| dispatch.epoch()));
        print_str(b" binding=");
        print_u64(running.binding.map_or(0, |binding| binding.executor_id));
        print_str(b"/");
        print_u64(running.binding.map_or(0, |binding| binding.receive_endpoint));
        print_str(b" physical=");
        print_u64(running.physical.map_or(0, |physical| physical.tcb));
        print_str(b"/");
        print_u64(running.physical.map_or(0, |physical| physical.pml4));
        print_str(b" provider-match=");
        print_u64(running.physical.is_some_and(|physical| {
            matches!(physical.domain, runtime::PhysicalDomain::Provider { domain, .. }
                if Some(domain) == provider)
        }) as u64);
        print_str(b" route-match=");
        print_u64((running.route == route) as u64);
        if let Ok(Some(frame)) = (&*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS))
            .top(running.lane)
        {
            print_str(b" top=");
            print_u64(match frame.key.kind {
                nt_component_suspension::SuspensionKind::Receive => 1,
                nt_component_suspension::SuspensionKind::RootIngress => 7,
                nt_component_suspension::SuspensionKind::ServiceWait => 2,
                nt_component_suspension::SuspensionKind::ProviderWait => 3,
                nt_component_suspension::SuspensionKind::LpcRequest => 4,
                nt_component_suspension::SuspensionKind::RootMaintenance => 5,
                nt_component_suspension::SuspensionKind::NestedRestore => 6,
                nt_component_suspension::SuspensionKind::GuiCopyout => 8,
            });
            print_str(b"/");
            print_u64(frame.key.id);
            print_str(b"/");
            print_u64(matches!(frame.phase, nt_component_suspension::SuspensionPhase::Resuming { .. }) as u64);
            print_str(b"/");
            print_u64(frame.owner.dispatch_id);
            print_str(b"/");
            print_u64(frame.owner.provider_generation);
        }
    } else {
        print_str(b" running=none");
    }
    if let Some(child) = snapshot.oldest {
        print_str(b" child=");
        print_u64(child.binding.tcb);
        print_str(b"/");
        print_u64(child.binding.pi as u64);
        print_str(b"/");
        print_u64(child.binding.badge);
        print_str(b"/");
        print_u64(child.admission_sequence);
        print_str(b" fault=");
        print_hex_u64(child.registers[1]);
        print_str(b"/");
        print_hex_u64(child.registers[3]);
    } else {
        print_str(b" child=none");
    }
    print_str(b"\n");
    error
}

pub(crate) fn trace_receive_phase(
    phase: &'static [u8],
    parent: nt_component_suspension::NestedExecutionIdentity,
    child: nt_component_suspension::ExternalAdmissionKey,
    owner: nt_component_suspension::SuspensionOwner,
) {
    if RECEIVE_PHASE_TRACES.fetch_add(1, Ordering::Relaxed) >= 128 {
        return;
    }
    print_str(b"[receive-child] phase=");
    print_str(phase);
    print_str(b" parent-lane=");
    print_u64(u64::from(parent.dispatch().lane().index));
    print_str(b" lane-generation=");
    print_u64(parent.dispatch().lane().generation);
    print_str(b" epoch=");
    print_u64(parent.dispatch().epoch());
    print_str(b" dispatch=");
    print_u64(owner.dispatch_id);
    print_str(b" provider-domain=");
    print_u64(owner.provider_domain);
    print_str(b" provider-generation=");
    print_u64(owner.provider_generation);
    print_str(b" child-tcb=");
    print_u64(child.executor());
    print_str(b" admission=");
    print_u64(child.admission_sequence());
    print_str(b"\n");
}

/// Leave an entered syscall pump at the root boundary while its own service Reply is parked.
/// No hosted child is selected here: root ingress can service any retained child normally.
pub(crate) unsafe fn prepare_service_wait_yield(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Result<Option<ServiceWaitYield>, runtime::Error> {
    if !(channel.caps.hosted_receive_yield || channel.caps.nested_service_wait_yield)
        || channel.kernel_caller.is_some()
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || crate::writable_fs::volume_owner::owns_volume()
        || runtime::hold_snapshot().running.is_some()
    {
        return Ok(None);
    }
    let Some(caller) = channel.logical_caller else { return Ok(None); };
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    else { return Ok(None); };
    let route = runtime::channel_route(channel)?.ok_or(runtime::Error::PhysicalIdentity)?;
    let dispatch = runtime::dispatch(route)?;
    let active = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let binding = (&*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS))
        .binding(dispatch.lane())
        .map_err(|_| runtime::Error::Admission)?;
    let provider =
        crate::current_win32k_provider_domain().ok_or(runtime::Error::PhysicalIdentity)?;
    let physical = runtime::physical_source(route)?;
    let pi = u32::try_from(caller.pi()).map_err(|_| runtime::Error::PhysicalIdentity)?;
    if active.lane != dispatch.lane()
        || route.identity().lane != dispatch.lane()
        || binding.executor_id != channel.tcb
        || binding.receive_endpoint != channel.fault_ep
        || !matches!(physical.kind, runtime::PhysicalSourceKind::Primary | runtime::PhysicalSourceKind::DispatchWorker { .. })
        || !matches!(physical.domain, runtime::PhysicalDomain::Provider { domain, .. } if domain == provider)
        || physical.pml4 != channel.pml4
        || physical.tcb != channel.tcb
        || u64::from(pi) != channel.client_pi
        || generation != channel.client_generation
        || !(&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY))
            .dispatch(active.dispatch_id)
            .is_some_and(|client| {
                client.logical_caller == Some(caller)
                    && client.tcb == caller.tcb()
                    && client.generation == generation
            })
    {
        return Err(runtime::Error::PhysicalIdentity);
    }
    let Some((reply, token)) = runtime::parked_service_wait_identity(route, dispatch)? else {
        return Ok(None);
    };
    Ok(Some(ServiceWaitYield { route, dispatch, reply, token }))
}

/// Observe an overdue independent root task without reentering the borrowed executive handler.
/// Admission and physical execution exclusion remain the outer root owner's responsibility.
pub(crate) unsafe fn prepare_root_maintenance_yield(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Result<Option<RootMaintenanceYield>, runtime::Error> {
    if !channel.caps.hosted_receive_yield
        || channel.kernel_caller.is_some()
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || crate::writable_fs::volume_owner::owns_volume()
        || runtime::receive_child_pending()
        || !crate::process_image_snapshot_work::due_for_outer_with_clock(monotonic_time_100ns)
    {
        return Ok(None);
    }
    let snapshot = runtime::hold_snapshot();
    if snapshot.oldest.is_some() { return Ok(None); }
    let Some(running) = snapshot.running else { return Ok(None); };
    let Some(caller) = channel.logical_caller else { return Ok(None); };
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    else { return Ok(None); };
    let route = runtime::channel_route(channel)?.ok_or(runtime::Error::PhysicalIdentity)?;
    let dispatch = runtime::dispatch(route)?;
    let Some(binding) = running.binding else { return Err(runtime::Error::Admission); };
    let Some(running_dispatch) = running.dispatch else { return Err(runtime::Error::Admission); };
    let active = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let provider = crate::current_win32k_provider_domain()
        .ok_or(runtime::Error::PhysicalIdentity)?;
    let physical = runtime::physical_source(route)?;
    let pi = u32::try_from(caller.pi()).map_err(|_| runtime::Error::PhysicalIdentity)?;
    let registered = (&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY))
        .dispatch(active.dispatch_id);
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    if running.lane != dispatch.lane()
        || running.route != Some(route)
        || running_dispatch != dispatch
        || running.quarantined != Some(false)
        || route.identity().lane != dispatch.lane()
        || active.lane != dispatch.lane()
        || active.dispatch_id == 0
        || binding.executor_id != channel.tcb
        || binding.receive_endpoint != channel.fault_ep
        || binding.reply_object == 0
        || runtime::current_reply(route)? != binding.reply_object
        || physical.tcb != channel.tcb
        || physical.pml4 != channel.pml4
        || running.physical != Some(physical)
        || !matches!(physical.kind,
            runtime::PhysicalSourceKind::Primary | runtime::PhysicalSourceKind::DispatchWorker { .. })
        || !matches!(physical.domain,
            runtime::PhysicalDomain::Provider { domain, .. } if domain == provider)
        || u64::from(pi) != channel.client_pi
        || generation != channel.client_generation
        || lanes.suspension_count(running.lane) != Ok(0)
        || lanes.external_depth(running.lane) != Ok(0)
        || !registered.is_some_and(|client| {
            client.logical_caller == Some(caller)
                && client.tcb == caller.tcb()
                && client.generation == generation
        })
    {
        return Err(runtime::Error::PhysicalIdentity);
    }
    // A pre-Receive Reply is normally Free. Query the exact physical TCB and retained cap;
    // an offered or foreign binding must not be mistaken for this dispatch's authority.
    let reply_is_free = {
        let _saved = crate::ipc_message::SavedMessageBuffer::capture();
        matches!(crate::spawn_hosts::query_component_reply_binding(
            channel.tcb, binding.reply_object,
        ), Ok(nt_component_suspension::ReplyBindingObservation::Free))
    };
    if !reply_is_free { return Err(runtime::Error::PhysicalIdentity); }
    let owner = nt_component_suspension::SuspensionOwner {
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        dispatch_id: active.dispatch_id,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: pi,
                client_generation: generation,
                client_tid: u64::from(caller.thread().thread_id()),
                client_badge: caller.badge(),
            },
        ),
    };
    if !owner.is_valid() { return Err(runtime::Error::PhysicalIdentity); }
    Ok(Some(RootMaintenanceYield {
        route, dispatch, reply: binding.reply_object, owner,
        captured_pass: crate::service_sec_image::root_maintenance_pass(),
    }))
}

/// The entered provider still borrows the executive handler. Only retained ingress and
/// registered physical dispatch metadata may establish this nested parent identity.
struct NestedYieldParent {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    binding: nt_component_suspension::LaneBinding,
    owner: nt_component_suspension::SuspensionOwner,
    shared_resume: SharedResumeSnapshot,
}

struct NestedYieldParentRoute {
    route: nt_component_suspension::peer_registry::PeerRoute,
    dispatch: nt_component_suspension::LaneDispatchIdentity,
    binding: nt_component_suspension::LaneBinding,
    active: nt_user_callback::DispatchContext,
    client: Win32kClientContext,
    provider: nt_provider_wait::ProviderDomainIdentity,
}

unsafe fn validate_nested_yield_parent_route(
    channel: &crate::spawn_hosts::PumpChannel,
    running: runtime::RunningSnapshot,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    generation: u64,
) -> Result<Option<NestedYieldParentRoute>, runtime::Error> {
    let Some(dispatch) = running.dispatch else { return Ok(None); };
    let Some(binding) = running.binding else { return Ok(None); };
    let route = runtime::channel_route(channel)
        .map_err(|error| trace_receive_failure(b"channel-route", error, channel, None))?
        .ok_or_else(|| trace_receive_failure(b"missing-route", runtime::Error::PhysicalIdentity, channel, None))?;
    let active = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    let registered_client = (&*core::ptr::addr_of!(WIN32K_DISPATCH_CLIENT_REGISTRY))
        .dispatch(active.dispatch_id);
    if active.lane != running.lane
        || binding.executor_id != channel.tcb
        || binding.receive_endpoint != channel.fault_ep
        || running.route != Some(route)
        || route.identity().lane != active.lane
        || !registered_client.is_some_and(|client| {
                client.logical_caller == Some(caller)
                    && client.tcb == caller.tcb()
                    && client.generation == generation
            })
    {
        return Err(trace_receive_failure(b"dispatch-identity", runtime::Error::PhysicalIdentity, channel, Some(route)));
    }
    let provider = crate::current_win32k_provider_domain().ok_or_else(||
        trace_receive_failure(b"provider-domain", runtime::Error::PhysicalIdentity, channel, Some(route)))?;
    if !running.physical.is_some_and(|physical| {
        matches!(physical.domain, runtime::PhysicalDomain::Provider { domain, .. } if domain == provider)
            && physical.pml4 == channel.pml4 && physical.tcb == channel.tcb
    }) {
        return Err(trace_receive_failure(b"physical-source", runtime::Error::PhysicalIdentity, channel, Some(route)));
    }
    let client = win32k_client_context_from_callback_client(registered_client.unwrap());
    Ok(Some(NestedYieldParentRoute { route, dispatch, binding, active, client, provider }))
}

unsafe fn finish_nested_yield_parent(
    channel: &crate::spawn_hosts::PumpChannel,
    parent: NestedYieldParentRoute,
    caller: nt_user_host::provider_logical_caller::ProviderLogicalCaller,
    generation: u64,
) -> Result<NestedYieldParent, runtime::Error> {
    let NestedYieldParentRoute { route, dispatch, binding, active, client, provider } = parent;
    let pi = u32::try_from(caller.pi()).map_err(|_| trace_receive_failure(
        b"client-pi-width", runtime::Error::PhysicalIdentity, channel, Some(route)))?;
    if u64::from(pi) != channel.client_pi || generation != channel.client_generation {
        return Err(trace_receive_failure(b"client-generation", runtime::Error::PhysicalIdentity, channel, Some(route)));
    }
    let shared_resume = capture_shared_resume_snapshot(active, client);
    let owner = nt_component_suspension::SuspensionOwner {
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        dispatch_id: active.dispatch_id,
        caller: nt_component_suspension::SuspensionCaller::Hosted(
            nt_component_suspension::SuspensionHostedClient {
                client_pi: pi,
                client_generation: generation,
                client_tid: u64::from(caller.thread().thread_id()),
                client_badge: caller.badge(),
            },
        ),
    };
    Ok(NestedYieldParent { route, dispatch, binding, owner, shared_resume })
}

/// Inspect only already-authenticated ingress and registered dispatch metadata. The outer
/// executive handler is still borrowed by the entered provider; no handler reborrow is allowed.
pub(crate) unsafe fn prepare_receive_yield(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Result<Option<ReceiveYield>, runtime::Error> {
    if !channel.caps.hosted_receive_yield
        || channel.kernel_caller.is_some()
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || crate::writable_fs::volume_owner::owns_volume()
    {
        return Ok(None);
    }
    let Some(caller) = channel.logical_caller else {
        return Ok(None);
    };
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    else {
        return Ok(None);
    };
    let snapshot = runtime::hold_snapshot();
    let Some(child) = snapshot.oldest else {
        return Ok(None);
    };
    if child.info >> 12 != 6 || child.info & 0xfff != 4 {
        return Ok(None);
    }
    let Some(observation) = native_image_fault_candidate(child.binding, child.registers)
        .map(ReceiveFaultCapture::NativeImage)
        .or_else(|| {
            stack_guard_fault_candidate(child.binding, child.registers)
                .map(ReceiveFaultCapture::StackGuard)
        })
        .or_else(|| {
            crate::exec_handler::private_residency::resident_read_fault_candidate(
                child.binding,
                caller.process(),
                child.registers,
            )
            .map(ReceiveFaultCapture::Resident)
        }) else {
        return Ok(None);
    };
    let Some(running) = snapshot.running else {
        return Ok(None);
    };
    let Some(parent_route) = validate_nested_yield_parent_route(
        channel, running, caller, generation,
    )? else { return Ok(None); };
    let Some(child_root) = crate::service_sec_image::receive_vspace::peek_root(child.binding)
    else {
        return Ok(None);
    };
    if !crate::service_sec_image::receive_vspace::validate_pair(
        child.binding.tcb,
        child_root,
        channel.tcb,
        channel.pml4,
    ) {
        return Ok(None);
    }
    let parent = finish_nested_yield_parent(channel, parent_route, caller, generation)?;
    let dispatch = parent.dispatch;
    let binding = parent.binding;
    let route = parent.route;
    let owner = parent.owner;
    let shared_resume = parent.shared_resume;
    let replaces = {
        // Canonical lane storage outlives any transient arena inherited by this pump.
        let _durable = crate::allocator::enter_durable();
        let lanes = &mut *core::ptr::addr_of_mut!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
        let replaces = lanes
            .top(running.lane)
            .map_err(|_| trace_receive_failure(b"lane-top", runtime::Error::Admission, channel, Some(route)))?
            .map(|frame| frame.key);
        if let Some(old_key) = replaces {
            lanes
                .reserve_receive_rearm_capacity(running.lane, binding.reply_object, old_key, owner)
                .map_err(|_| trace_receive_failure(b"rearm-capacity", runtime::Error::Capacity, channel, Some(route)))?;
        } else {
            lanes
                .reserve_receive_capacity(running.lane, binding.reply_object, owner)
                .map_err(|_| trace_receive_failure(b"receive-capacity", runtime::Error::Capacity, channel, Some(route)))?;
        }
        replaces
    };
    let child_key =
        runtime::prepare_receive_settlement(child, observation, channel.tcb, channel.pml4, owner)
            .map_err(|error| trace_receive_failure(b"settlement", error, channel, Some(route)))?;
    let parent = runtime::nested::park_current()
        .map_err(|error| trace_receive_failure(b"park-parent", error, channel, Some(route)))?
        .ok_or_else(|| trace_receive_failure(b"missing-parent", runtime::Error::PhysicalIdentity, channel, Some(route)))?;
    let identity = parent.identity();
    if let Err((_error, retained_parent)) =
        runtime::bind_receive_settlement(child, parent, dispatch)
    {
        // The actual parent row and child barrier remain retained after a physical park.
        let _retained_parent = retained_parent;
        panic!("receive child binding failed after parent park");
    }
    trace_receive_phase(b"parked", identity, child_key, owner);
    Ok(Some(ReceiveYield {
        parent: identity,
        child: child_key,
        owner,
        replaces,
        shared_resume,
    }))
}

/// Prepare one ordinary root Call without entering the borrowed executive handler. The parent
/// is parked but deliberately left unbound: the serialized root owner must authenticate the
/// child's File route before it may bind/deliver it, or perform an undelivered parent unwind.
/// This entry is dormant until both outer outcomes have exact native checkpoints and an
/// initial-dispatch provenance gate excludes resumed provider/callback receive halves.
pub(crate) unsafe fn prepare_root_ingress_yield(
    channel: &crate::spawn_hosts::PumpChannel,
) -> Result<Option<RootIngressYield>, runtime::Error> {
    if !channel.caps.hosted_receive_yield
        || channel.kernel_caller.is_some()
        || channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || crate::writable_fs::volume_owner::owns_volume()
    {
        return Ok(None);
    }
    let Some(provenance) = channel.initial_root_dispatch else { return Ok(None); };
    let Some(caller) = channel.logical_caller else { return Ok(None); };
    let nt_user_host::process_identity::ProcessGeneration::Hosted(generation) =
        caller.process().generation
    else { return Ok(None); };
    let snapshot = runtime::hold_snapshot();
    let (Some(child), Some(running)) = (snapshot.oldest, snapshot.running) else {
        return Ok(None);
    };
    if child.info >> 12 != nt_syscall_abi::NT_NATIVE_SYSCALL_LABEL {
        return Ok(None);
    }
    let Some(parent_route) = validate_nested_yield_parent_route(
        channel, running, caller, generation,
    )? else { return Ok(None); };
    if parent_route.route != provenance.route()
        || parent_route.dispatch != provenance.dispatch()
        || parent_route.binding.executor_id != provenance.tcb()
        || parent_route.binding.reply_object != provenance.reply()
    {
        return Err(runtime::Error::PhysicalIdentity);
    }
    let Some(child_root) = crate::service_sec_image::receive_vspace::peek_root(child.binding)
    else { return Ok(None); };
    if !crate::service_sec_image::receive_vspace::validate_pair(
        child.binding.tcb, child_root, channel.tcb, channel.pml4,
    ) {
        return Ok(None);
    }
    let parent = finish_nested_yield_parent(channel, parent_route, caller, generation)?;
    {
        let _durable = crate::allocator::enter_durable();
        let lanes = &mut *core::ptr::addr_of_mut!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
        lanes.reserve_root_ingress_capacity(
            running.lane, parent.binding.reply_object, parent.owner,
        ).map_err(|_| runtime::Error::Capacity)?;
    }
    let admission = runtime::prepare_root_ingress_pass(child)?;
    match runtime::nested::park_current_for_root(admission) {
        runtime::nested::RootParkOutcome::NoRunningLane(proof)
        | runtime::nested::RootParkOutcome::RefusedNoEffect(_, proof) => {
            if runtime::cancel_unbound_root_ingress_pass(child, admission, proof).is_ok() {
                Ok(None)
            } else {
                Ok(Some(RootIngressYield::Retained { child: admission }))
            }
        }
        runtime::nested::RootParkOutcome::Retained(_) => {
            Ok(Some(RootIngressYield::Retained { child: admission }))
        }
        runtime::nested::RootParkOutcome::Parked(handle) => {
            Ok(Some(RootIngressYield::ParkedUnbound {
                ticket: handle.ticket(), child: admission, owner: parent.owner,
                shared_resume: parent.shared_resume,
            }))
        }
    }
}

pub(crate) unsafe fn receive_continuation_is_current(
    channel: &crate::spawn_hosts::PumpChannel,
    yielded: ReceiveYield,
) -> bool {
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    let lane = yielded.parent.dispatch().lane();
    let key = nt_component_suspension::SuspensionKey::receive(yielded.child.admission_sequence());
    lanes.running() == Some(lane)
        && lanes.active_dispatch_identity(lane).ok().flatten() == Some(yielded.parent.dispatch())
        && lanes.binding(lane).is_ok_and(|binding| {
            binding.executor_id == channel.tcb && binding.receive_endpoint == channel.fault_ep
        })
        && runtime::channel_route(channel).is_ok_and(|route| route == Some(yielded.parent.route()))
        && lanes.frame(lane, key).is_ok_and(|frame| {
            frame.is_some_and(|frame| {
                frame.owner == yielded.owner
                    && matches!(
                        frame.phase,
                        nt_component_suspension::SuspensionPhase::Resuming { .. }
                    )
            })
        })
}

/// The first authority predicate a parked service-wait continuation failed on resume.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ServiceWaitStale {
    ChannelKind,
    RouteLane,
    ChannelRoute,
    Dispatch,
    Binding,
    Reply,
    FrameNotResuming,
    NotRunning,
    StillExternalTop,
    Lookup,
}

impl ServiceWaitStale {
    pub(crate) const fn name(self) -> &'static [u8] {
        match self {
            Self::ChannelKind => b"channel-kind",
            Self::RouteLane => b"route-lane",
            Self::ChannelRoute => b"channel-route",
            Self::Dispatch => b"dispatch",
            Self::Binding => b"binding",
            Self::Reply => b"reply",
            Self::FrameNotResuming => b"frame-not-resuming",
            Self::NotRunning => b"not-running",
            Self::StillExternalTop => b"still-external-top",
            Self::Lookup => b"lookup",
        }
    }
}

/// Authenticate a parked service-wait continuation before its receive half resumes. Each
/// predicate is checked separately so a refusal names the exact authority that changed.
pub(crate) unsafe fn service_wait_continuation_is_current(
    channel: &crate::spawn_hosts::PumpChannel,
    yielded: ServiceWaitYield,
) -> Result<(), ServiceWaitStale> {
    if channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || !(channel.caps.hosted_receive_yield || channel.caps.nested_service_wait_yield)
        || channel.kernel_caller.is_some()
    {
        return Err(ServiceWaitStale::ChannelKind);
    }
    let lane = yielded.dispatch.lane();
    if yielded.route.identity().lane != lane {
        return Err(ServiceWaitStale::RouteLane);
    }
    if runtime::channel_route(channel).ok().flatten() != Some(yielded.route) {
        return Err(ServiceWaitStale::ChannelRoute);
    }
    if runtime::dispatch(yielded.route).ok() != Some(yielded.dispatch) {
        return Err(ServiceWaitStale::Dispatch);
    }
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    if !lanes.binding(lane).is_ok_and(|binding| {
        binding.executor_id == channel.tcb
            && binding.receive_endpoint == channel.fault_ep
    }) {
        return Err(ServiceWaitStale::Binding);
    }
    if runtime::current_reply(yielded.route).ok() != Some(yielded.reply) {
        return Err(ServiceWaitStale::Reply);
    }
    let key = nt_component_suspension::SuspensionKey::service_wait(yielded.token);
    if !lanes.frame(lane, key).is_ok_and(|frame| frame.is_some_and(|frame|
        matches!(frame.phase, nt_component_suspension::SuspensionPhase::Resuming { .. })))
    {
        return Err(ServiceWaitStale::FrameNotResuming);
    }
    if lanes.running() != Some(lane) {
        return Err(ServiceWaitStale::NotRunning);
    }
    if lanes.external_top(lane).ok() == Some(Some(yielded.token)) {
        return Err(ServiceWaitStale::StillExternalTop);
    }
    // The individual predicates above are the exact readiness rule; keep the runtime's own
    // composed check authoritative so the two can never drift apart.
    match runtime::service_wait_resume_completed_exact(
        yielded.route, yielded.dispatch, yielded.reply, yielded.token,
    ) {
        Ok(true) => Ok(()),
        _ => Err(ServiceWaitStale::Lookup),
    }
}

/// Print the refused authority with the identities a diagnosis needs.
pub(crate) unsafe fn trace_service_wait_stale(
    channel: &crate::spawn_hosts::PumpChannel,
    yielded: ServiceWaitYield,
    stale: ServiceWaitStale,
) {
    static TRACES: AtomicU64 = AtomicU64::new(0);
    if TRACES.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    let lane = yielded.dispatch.lane();
    print_str(b"[service-wait-stale] reason=");
    print_str(stale.name());
    print_str(b" lane/gen/epoch/token=");
    print_u64(u64::from(lane.index)); print_str(b"/");
    print_u64(lane.generation); print_str(b"/");
    print_u64(yielded.dispatch.epoch()); print_str(b"/");
    print_u64(yielded.token);
    print_str(b" route-lane=");
    print_u64(u64::from(yielded.route.identity().lane.index));
    print_str(b" wait-reply/current-reply/channel-reply=");
    print_u64(yielded.reply); print_str(b"/");
    print_u64(runtime::current_reply(yielded.route).unwrap_or(u64::MAX)); print_str(b"/");
    print_u64(channel.reply_cap);
    print_str(b" current-epoch=");
    print_u64(runtime::dispatch(yielded.route).map_or(u64::MAX, |dispatch| dispatch.epoch()));
    print_str(b" running-lane=");
    print_u64(lanes.running().map_or(u64::MAX, |running| u64::from(running.index)));
    print_str(b" external-top/depth=");
    print_u64(lanes.external_top(lane).ok().flatten().unwrap_or(u64::MAX)); print_str(b"/");
    print_u64(lanes.external_depth(lane).map_or(u64::MAX, |depth| depth as u64));
    print_str(b"\n");
}

/// Authenticate the exact component lane and original receive half before leaving maintenance.
/// No Reply or request is sent here; a stale route or generation retains the parked owner.
pub(crate) unsafe fn root_maintenance_continuation_is_current(
    channel: &crate::spawn_hosts::PumpChannel,
    yielded: RootMaintenanceYield,
) -> bool {
    if channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || !channel.caps.hosted_receive_yield
        || channel.kernel_caller.is_some()
        || yielded.route.identity().lane != yielded.dispatch.lane()
        || runtime::channel_route(channel).ok().flatten() != Some(yielded.route)
        || runtime::dispatch(yielded.route).ok() != Some(yielded.dispatch)
        || runtime::current_reply(yielded.route).ok() != Some(yielded.reply)
    {
        return false;
    }
    let lane = yielded.dispatch.lane();
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    if lanes.running() != Some(lane)
        || lanes.active_dispatch_identity(lane).ok().flatten() != Some(yielded.dispatch)
        || !lanes.binding(lane).is_ok_and(|binding| {
            binding.executor_id == channel.tcb
                && binding.receive_endpoint == channel.fault_ep
                && binding.reply_object == yielded.reply
        })
        || !runtime::physical_source(yielded.route).is_ok_and(|physical| {
            physical.tcb == channel.tcb && physical.pml4 == channel.pml4
        })
    {
        return false;
    }
    lanes.top(lane).is_ok_and(|frame| frame.is_some_and(|frame| {
        frame.key.kind == nt_component_suspension::SuspensionKind::RootMaintenance
            && frame.owner == yielded.owner
            && matches!(frame.phase,
                nt_component_suspension::SuspensionPhase::MaintenanceResuming { .. })
    }))
}

/// A route-refusal unwind restored the original physical parent and cancelled the undelivered
/// child. Only that original Win32k receive half may run; no RootIngress frame was admitted.
pub(crate) unsafe fn root_ingress_unwind_continuation_is_current(
    channel: &crate::spawn_hosts::PumpChannel,
    yielded: RootIngressYield,
    parent: nt_component_suspension::NestedExecutionIdentity,
    reply: u64,
    expected_dispatch_id: u64,
) -> bool {
    let RootIngressYield::ParkedUnbound { ticket, child, owner, .. } = yielded else {
        return false;
    };
    let route = parent.route();
    let dispatch = parent.dispatch();
    let lane = dispatch.lane();
    if channel.caps.kind != crate::spawn_hosts::ReqKind::Syscall
        || !channel.caps.hosted_receive_yield
        || channel.kernel_caller.is_some()
        || ticket.identity() != parent
        || child.reply() == reply
        || expected_dispatch_id == 0 || owner.dispatch_id != expected_dispatch_id
        || !channel.initial_root_dispatch.is_some_and(|initial| {
            initial.route() == route && initial.dispatch() == dispatch
                && initial.tcb() == channel.tcb && initial.reply() == reply
        })
        || runtime::channel_route(channel).ok().flatten() != Some(route)
        || runtime::dispatch(route).ok() != Some(dispatch)
        || runtime::current_reply(route).ok() != Some(reply)
        || !runtime::physical_source(route).is_ok_and(|source| {
            source.tcb == channel.tcb && source.pml4 == channel.pml4
        })
    {
        return false;
    }
    let lanes = &*core::ptr::addr_of!(crate::service_sec_image::COMPONENT_SUSPENSIONS);
    lanes.running() == Some(lane)
        && lanes.active_dispatch_identity(lane).ok().flatten() == Some(dispatch)
        && lanes.binding(lane).is_ok_and(|binding| {
            binding.executor_id == channel.tcb
                && binding.receive_endpoint == channel.fault_ep
                && binding.reply_object == reply
        })
}

/// Preserve an entered, unsupported return verbatim. The root owner fences this snapshot with
/// its original and adopted Replies until a separately authenticated transfer is available.
pub(crate) unsafe fn unclassified_root_maintenance_return(
    pending: PendingRootMaintenanceDispatch,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
) -> RootMaintenancePumpReturn {
    RootMaintenancePumpReturn {
        reply_cap: pump.reply_cap,
        completion: RootMaintenancePumpCompletion::Unclassified(SuspendedPumpSnapshot {
            pump, channel, callback_token: None,
            // An unclassified return may follow a nested service that already parked this
            // page. The physical page can now belong to another dispatch. Keep the exact
            // previously captured publication as retained evidence; it grants no new page
            // write, Reply or completion authority while this raw result is quarantined.
            ..pending.snapshot
        }),
    }
}

/// Resume only the receive half after the exact maintenance owner restored its physical hold.
/// A refusal here is retained by that owner; it is never a completed provider or syscall result.
#[inline(never)]
pub(crate) unsafe fn resume_suspended_root_maintenance_component(
    pending: PendingRootMaintenanceDispatch,
) -> RootMaintenancePumpReturn {
    let original_reply = pending.snapshot.pump.reply_cap;
    if !select_and_restore_shared_resume_snapshot(
        pending.snapshot.shared_resume, pending.snapshot.dispatch, pending.snapshot.client,
    ).1
    {
        return RootMaintenancePumpReturn { completion: RootMaintenancePumpCompletion::RetainedFailure(
            nt_process::STATUS_INVALID_PARAMETER), reply_cap: original_reply };
    }
    let channel = pending.snapshot.channel;
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), pending.snapshot.dispatch,
    );
    let result = crate::spawn_hosts::component_pump_continue_root_maintenance(
        &channel, &pending.snapshot.pump,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    let pump = match result {
        Ok(pump) => pump,
        Err(status) => return RootMaintenancePumpReturn {
            completion: RootMaintenancePumpCompletion::RetainedFailure(status), reply_cap: original_reply,
        },
    };
    classify_root_maintenance_returned_pump(pending, pump, channel,
        RootMaintenancePagePhase::Active)
}

/// Classify a returned receive exactly once, including a receive resumed after its nested
/// service parent settled. This never enters the original maintenance receive again.
pub(crate) unsafe fn classify_root_maintenance_returned_pump(
    pending: PendingRootMaintenanceDispatch,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    page_phase: RootMaintenancePagePhase,
) -> RootMaintenancePumpReturn {
    let original_reply = pending.snapshot.pump.reply_cap;
    if page_phase == RootMaintenancePagePhase::Uncertain {
        return unclassified_root_maintenance_return(pending, pump, channel);
    }
    // The nested scheduler may already have parked the exact page before returning. A second
    // settlement would lose that owner. A retained GUI Reply keeps the page active for its
    // claimed, exact physical Reply and is settled only after that Reply returns.
    let gui_reply = pump.gui_copyout_reply.is_some();
    let gui_pending = pump.gui_copyout_pending.is_some();
    let returned_snapshot = if page_phase == RootMaintenancePagePhase::Parked {
        Some(pending.snapshot.shared_resume)
    } else {
        try_capture_exact_shared_resume_snapshot(pending.snapshot.dispatch,
            pending.snapshot.client)
    };
    if page_phase == RootMaintenancePagePhase::Active && !gui_reply && !gui_pending
        && settle_root_maintenance_pump_page(
            pending.snapshot.dispatch, pending.snapshot.client, &pump, returned_snapshot,
        ).is_err()
    { return unclassified_root_maintenance_return(pending, pump, channel); }
    // A nested service may intercept the resumed receive and park its lane
    // without publishing a service_wait_yield. Record the raw returned shape
    // before classification so an owner-store refusal can distinguish it.
    static ROOT_RETURN_SHAPE_TRACES: AtomicU64 = AtomicU64::new(0);
    let provider_suspended = pump.provider_wait_suspended();
    let provider_request = pump.provider_wait_request.is_some();
    let lane_not_running = (&*core::ptr::addr_of!(COMPONENT_SUSPENSIONS))
        .phase(pending.yielded.dispatch.lane())
        != Ok(nt_component_suspension::LanePhase::Running);
    if (provider_suspended || pump.service_wait_yield.is_some()
            || pump.nested_restore_yield.is_some() || lane_not_running)
        && ROOT_RETURN_SHAPE_TRACES.fetch_add(1, Ordering::Relaxed) < 32
    {
        print_str(b"[root-pump-return-shape] old-reply="); print_u64(original_reply);
        print_str(b" returned-reply="); print_u64(pump.reply_cap);
        print_str(b" provider-suspended="); print_u64(provider_suspended as u64);
        print_str(b" provider-request="); print_u64(provider_request as u64);
        print_str(b" service-deferred=");
        print_u64((provider_suspended && !provider_request) as u64);
        print_str(b" service-wait-yield=");
        print_u64(pump.service_wait_yield.is_some() as u64);
        print_str(b" service-token=");
        print_u64(pump.service_wait_yield.map_or(0, |yielded| yielded.token));
        print_str(b" nested-acknowledged-wait=");
        print_u64(pump.nested_acknowledged_wait_yield as u64);
        print_str(b" nested-restore-yield=");
        print_u64(pump.nested_restore_yield.is_some() as u64);
        print_str(b" nested-ticket-seq=");
        print_u64(pump.nested_restore_yield.map_or(0, |ticket| ticket.identity().sequence()));
        print_str(b" nested-ticket-route=");
        print_u64(pump.nested_restore_yield.map_or(0,
            |ticket| ticket.identity().route().badge()));
        print_str(b" nested-ticket-epoch=");
        print_u64(pump.nested_restore_yield.map_or(0,
            |ticket| ticket.identity().dispatch().epoch()));
        print_str(b" lane-not-running="); print_u64(lane_not_running as u64);
        print_str(b" completed="); print_u64(pump.completed as u64);
        print_str(b" status="); print_u64(pump.status as u32 as u64);
        print_str(b"\n");
    }
    let reply_cap = pump.reply_cap;
    use nt_user_host::pump_pause::PumpPause;
    let completion = match pump.pause() {
        PumpPause::CaptureRefused => {
            RootMaintenancePumpCompletion::CaptureRefused(pending, pump, channel)
        }
        PumpPause::GuiCopyoutReply => {
            let Some(shared_resume) = returned_snapshot.filter(|_| page_phase == RootMaintenancePagePhase::Active)
            else { return unclassified_root_maintenance_return(pending, pump, channel); };
            RootMaintenancePumpCompletion::GuiCopyoutReply(SuspendedPumpSnapshot {
                pump, channel, callback_token: None, shared_resume, ..pending.snapshot
            })
        }
        PumpPause::GuiCopyoutPending => {
            let Some(shared_resume) = returned_snapshot.filter(|_| page_phase == RootMaintenancePagePhase::Active)
            else { return unclassified_root_maintenance_return(pending, pump, channel); };
            RootMaintenancePumpCompletion::GuiCopyoutPending(SuspendedPumpSnapshot {
                pump, channel, callback_token: None, shared_resume, ..pending.snapshot
            })
        }
        PumpPause::NestedRestore => {
            let Some(shared_resume) = returned_snapshot else {
                return unclassified_root_maintenance_return(pending, pump, channel);
            };
            RootMaintenancePumpCompletion::NestedServiceTail(SuspendedPumpSnapshot {
                pump, channel, callback_token: None,
                shared_resume,
                ..pending.snapshot
            })
        }
        PumpPause::RootMaintenance => {
            let yielded = pump.maintenance_yield.expect("classified root maintenance");
            let Some(shared_resume) = returned_snapshot else {
                return unclassified_root_maintenance_return(pending, pump, channel);
            };
            RootMaintenancePumpCompletion::MaintenanceReparked(PendingRootMaintenanceDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, callback_token: None,
                    shared_resume,
                    ..pending.snapshot
                },
            })
        }
        PumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            RootMaintenancePumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, callback_token: None,
                    shared_resume: yielded.shared_resume,
                    ..pending.snapshot
                },
            })
        }
        PumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            let Some(shared_resume) = returned_snapshot else {
                return unclassified_root_maintenance_return(pending, pump, channel);
            };
            RootMaintenancePumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, callback_token: None,
                    shared_resume,
                    ..pending.snapshot
                },
            })
        }
        PumpPause::ProviderWait | PumpPause::LpcWait | PumpPause::Callback
            | PumpPause::Completed => match classify_returned_win32k_pump(pending.snapshot, pump) {
            Ok(completion) => RootMaintenancePumpCompletion::Restored(completion),
            Err((_status, raw)) => {
                return unclassified_root_maintenance_return(pending, raw, channel);
            }
        },
        // Retained verbatim with both Replies; never reduced to a status.
        unowned @ (PumpPause::RootIngress | PumpPause::NestedRestoreQuarantined
            | PumpPause::NestedChildReady | PumpPause::NestedChildQuarantined
            | PumpPause::Scheduler | PumpPause::ServiceDeferred | PumpPause::Wall) => {
            trace_unowned_pump_pause(b"root-maintenance", unowned, pending.snapshot.dispatch,
                pending.snapshot.client, pump.status);
            return unclassified_root_maintenance_return(pending, pump, channel);
        }
    };
    RootMaintenancePumpReturn { reply_cap, completion }
}

/// Capture the exact returned receive half before a later dispatch can reuse shared output.
/// The caller owns entry into this effectful classifier and retains its typed result.
#[inline(never)]
unsafe fn classify_returned_win32k_pump(
    snapshot: SuspendedPumpSnapshot,
    mut pump: crate::spawn_hosts::PumpResult,
) -> Result<ProviderWaitPumpCompletion, (u32, crate::spawn_hosts::PumpResult)> {
    use nt_user_host::pump_pause::PumpPause;
    let pause = pump.pause();
    if pause == PumpPause::CaptureRefused {
        return Err((nt_process::STATUS_INVALID_PARAMETER, pump));
    }
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt,
        snapshot.dispatch.dispatch_id,
        snapshot.dispatch.ssn,
        pump.result,
        pump.completed,
    );
    retire_win32k_on_wall(&pump);
    let completion = match pause {
        PumpPause::ProviderWait => {
            let request = pump.provider_wait_request.expect("classified provider wait");
            ProviderWaitPumpCompletion::Reparked(PendingProviderWaitDispatch {
                request,
                dispatch: snapshot.dispatch,
                client: snapshot.client,
                shared_resume: try_capture_exact_shared_resume_snapshot(snapshot.dispatch, snapshot.client),
                nested_user_callback: false,
                arg_snapshot_len: snapshot.arg_snapshot_len,
                arg_snapshot: snapshot.arg_snapshot,
            })
        }
        PumpPause::LpcWait => match capture_lpc_wait_repark(
            snapshot.dispatch, snapshot.client, false,
            snapshot.arg_snapshot_len, snapshot.arg_snapshot,
        ) {
            Some(next) => ProviderWaitPumpCompletion::LpcReparked(next),
            None => return Err((0xC000_0001, pump)),
        },
        PumpPause::Callback => ProviderWaitPumpCompletion::UserCallbackSuspended,
        PumpPause::Completed => complete_resumed_dispatch(
            snapshot.dispatch, snapshot.client, false,
            snapshot.arg_snapshot_len, snapshot.arg_snapshot, pump,
        ),
        // The caller retains the raw pump of every other pause.
        _ => return Err((pump.status as u32, pump)),
    };
    Ok(completion)
}

/// Classify an entered root-unwind receive exactly once. Unsupported nested/root/scheduler
/// yields remain in the caller's raw owner for quarantine, never a fabricated Failed result.
pub(crate) unsafe fn classify_root_ingress_unwind_result(
    snapshot: SuspendedPumpSnapshot,
    pump: crate::spawn_hosts::PumpResult,
) -> Result<RootIngressUnwindPumpCompletion, u32> {
    use nt_user_host::pump_pause::PumpPause;
    match pump.pause() {
        PumpPause::CaptureRefused | PumpPause::RootIngress | PumpPause::NestedRestore
            | PumpPause::NestedRestoreQuarantined | PumpPause::Scheduler => {
            Err(nt_process::STATUS_INVALID_PARAMETER)
        }
        PumpPause::RootMaintenance => {
            let yielded = pump.maintenance_yield.expect("classified root maintenance");
            Ok(RootIngressUnwindPumpCompletion::MaintenanceReparked(PendingRootMaintenanceDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, callback_token: None,
                    shared_resume: capture_shared_resume_snapshot(snapshot.dispatch, snapshot.client),
                    ..snapshot
                },
            }))
        }
        PumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            Ok(RootIngressUnwindPumpCompletion::ReceiveReparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, callback_token: None, shared_resume: yielded.shared_resume, ..snapshot
                },
            }))
        }
        PumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            Ok(RootIngressUnwindPumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, callback_token: None,
                    shared_resume: capture_shared_resume_snapshot(snapshot.dispatch, snapshot.client),
                    ..snapshot
                },
            }))
        }
        PumpPause::Completed | PumpPause::Callback | PumpPause::ProviderWait
            | PumpPause::ServiceDeferred | PumpPause::LpcWait | PumpPause::NestedChildReady
            | PumpPause::NestedChildQuarantined | PumpPause::GuiCopyoutReply
            | PumpPause::GuiCopyoutPending | PumpPause::Wall => {
            classify_returned_win32k_pump(snapshot, pump)
                .map(RootIngressUnwindPumpCompletion::Restored)
                .map_err(|(status, _raw)| status)
        }
    }
}

/// The parent has been physically restored and its undelivered child cancelled. Restore the
/// saved client window, then enter only the existing receive half; the owner records Entering
/// before calling this function and retains every returned outcome.
pub(crate) unsafe fn resume_root_ingress_after_unwind_receive(
    pending: PendingRootIngressDispatch,
    parent: nt_component_suspension::NestedExecutionIdentity,
) -> Result<crate::spawn_hosts::PumpResult, u32> {
    if !root_ingress_unwind_continuation_is_current(
        &pending.snapshot.channel, pending.yielded, parent, pending.snapshot.pump.reply_cap,
        pending.snapshot.dispatch.dispatch_id,
    ) {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    if !select_and_restore_shared_resume_snapshot(
        pending.snapshot.shared_resume, pending.snapshot.dispatch, pending.snapshot.client,
    ).1
    {
        return Err(nt_process::STATUS_INVALID_PARAMETER);
    }
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), pending.snapshot.dispatch);
    let result = crate::spawn_hosts::component_pump_continue_root_ingress_after_unwind(
        &pending.snapshot.channel, &pending.snapshot.pump, parent,
        pending.snapshot.dispatch.dispatch_id,
    );
    core::ptr::write(core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH), previous);
    if let Ok(pump) = &result {
        settle_pump_page(pending.snapshot.dispatch, pending.snapshot.client, pump,
            b"root-unwind-resume");
    }
    result
}

/// Restore the physical parent first, then borrow its exact page claim for one page effect.
/// The Parent retains both resources through any refusal; only an acknowledged page write
/// releases the pre-reserved callback transfer to the continuing pump.
pub(crate) enum ReceivePageRestoreOutcome {
    Ready(crate::service_sec_image::GuiCallbackTransfer),
    Deferred(runtime::ReceiveSettlementBoundary),
    Fenced,
}

unsafe fn restore_claimed_receive_page(
    pending: &PendingReceiveDispatch,
    mut boundary: runtime::ReceiveSettlementBoundary,
) -> ReceivePageRestoreOutcome {
    let key = boundary.key;
    if key.parent != pending.yielded.parent || key.child != pending.yielded.child
        || boundary.parent.as_ref().map(|parent| parent.identity()) != Some(key.parent)
    {
        if let Some(parent) = boundary.parent.as_ref() {
            let _ = runtime::nested::quarantine_claimed_receive_parent(parent.ticket());
        }
        return ReceivePageRestoreOutcome::Fenced;
    }
    let restore = if boundary.restore_pending {
        match boundary.parent.as_ref() {
            Some(parent) => runtime::nested::restore_pending_claimed_receive_parent(parent.ticket(), key),
            None => return ReceivePageRestoreOutcome::Fenced,
        }
    } else {
        runtime::nested::restore_claimed_receive_parent(&mut boundary.parent, key)
    };
    let ticket = match restore {
        Ok(runtime::nested::ClaimedReceiveParentRestore::Restored(ticket)) => ticket,
        Ok(runtime::nested::ClaimedReceiveParentRestore::NoEffectPending(_)) => {
            boundary.restore_pending = true;
            return ReceivePageRestoreOutcome::Deferred(boundary);
        }
        Ok(runtime::nested::ClaimedReceiveParentRestore::Fenced(ticket)) => {
            let _ = runtime::nested::quarantine_claimed_receive_parent(ticket);
            return ReceivePageRestoreOutcome::Fenced;
        }
        Err(_) => {
            if let Some(parent) = boundary.parent.as_ref() {
                let _ = runtime::nested::quarantine_claimed_receive_parent(parent.ticket());
            }
            return ReceivePageRestoreOutcome::Fenced;
        }
    };
    let page = runtime::nested::with_restored_receive_page_claim(ticket, key, |claim| {
        select_and_restore_claimed_page_snapshot(
            pending.snapshot.shared_resume, pending.snapshot.dispatch, pending.snapshot.client,
            claim,
        )
    });
    if !matches!(page, Ok(SharedResumeSelection::Applied)) {
        if runtime::nested::quarantine_receive_page_restore(ticket, key).is_err() {
            let _ = runtime::nested::quarantine_claimed_receive_parent(ticket);
        }
        return ReceivePageRestoreOutcome::Fenced;
    }
    let resources = match runtime::nested::take_and_ack_restored_receive_resources(ticket, key) {
        Ok(resources) => resources,
        Err(_) => {
            let _ = runtime::nested::quarantine_claimed_receive_parent(ticket);
            return ReceivePageRestoreOutcome::Fenced;
        }
    };
    ReceivePageRestoreOutcome::Ready(resources.callback_transfer)
}

/// Its pump state lives in this frame only while the receive runs, not in each caller (#703).
#[inline(never)]
pub(crate) unsafe fn resume_suspended_receive_component(
    pending: &PendingReceiveDispatch,
    boundary: runtime::ReceiveSettlementBoundary,
) -> ReceivePumpCompletion {
    let callback_transfer = match restore_claimed_receive_page(pending, boundary) {
        ReceivePageRestoreOutcome::Ready(callback_transfer) => callback_transfer,
        ReceivePageRestoreOutcome::Deferred(boundary) => return ReceivePumpCompletion::Deferred(boundary),
        ReceivePageRestoreOutcome::Fenced => return ReceivePumpCompletion::Fenced,
    };
    trace_receive_phase(
        b"parent-restored",
        pending.yielded.parent,
        pending.yielded.child,
        pending.yielded.owner,
    );
    let channel = pending.snapshot.channel;
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        pending.snapshot.dispatch,
    );
    let result = crate::spawn_hosts::component_pump_continue_receive(&channel, &pending.snapshot.pump);
    trace_receive_phase(
        b"receive-continued",
        pending.yielded.parent,
        pending.yielded.child,
        pending.yielded.owner,
    );
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous,
    );
    let mut pump = match result {
        Ok(pump) => pump,
        Err(status) => {
            return ReceivePumpCompletion::Restored(ProviderWaitPumpCompletion::Failed(
                status as i32,
            ), callback_transfer)
        }
    };
    use nt_user_host::pump_pause::ResumePumpPause;
    let pause = pump.pause().resumed();
    // #671: the receive parent row was taken before this pump, so the frame is a plain
    // Resuming frame. Its GUI copyout keeps the exact page until the GUI owner captures it.
    let gui_owned = pause == ResumePumpPause::GuiCopyoutPending;
    if !gui_owned {
        settle_pump_page(pending.snapshot.dispatch, pending.snapshot.client, &pump,
            b"receive-resume");
    }
    if gui_owned {
        return ReceivePumpCompletion::GuiCopyoutPending(pump, channel, callback_transfer);
    }
    match pause {
        ResumePumpPause::CaptureRefused => {
            return ReceivePumpCompletion::CaptureRefused(*pending, pump, channel, callback_transfer);
        }
        ResumePumpPause::Receive => {
            let yielded = pump.receive_yield().expect("classified Receive");
            return ReceivePumpCompletion::Reparked(PendingReceiveDispatch {
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel, callback_token: None,
                    shared_resume: yielded.shared_resume,
                    ..pending.snapshot
                },
            });
        }
        ResumePumpPause::ServiceWait => {
            let yielded = pump.service_wait_yield.expect("classified service wait");
            return ReceivePumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
                direct_page_restore: DirectSourcePageRestore::None,
                yielded,
                snapshot: SuspendedPumpSnapshot {
                    pump, channel,
                    dispatch: pending.snapshot.dispatch,
                    client: pending.snapshot.client,
                    callback_token: None,
                    shared_resume: capture_shared_resume_snapshot(pending.snapshot.dispatch, pending.snapshot.client),
                    arg_snapshot_len: pending.snapshot.arg_snapshot_len,
                    arg_snapshot: pending.snapshot.arg_snapshot,
                },
            });
        }
        _ => {}
    }
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt,
        pending.snapshot.dispatch.dispatch_id,
        pending.snapshot.dispatch.ssn,
        pump.result,
        pump.completed,
    );
    retire_win32k_on_wall(&pump);
    let completion = match pause {
        ResumePumpPause::ProviderWait => {
            let request = pump.provider_wait_request.expect("classified provider wait");
            ProviderWaitPumpCompletion::Reparked(PendingProviderWaitDispatch {
                request,
                dispatch: pending.snapshot.dispatch,
                client: pending.snapshot.client,
                shared_resume: try_capture_exact_shared_resume_snapshot(pending.snapshot.dispatch, pending.snapshot.client),
                nested_user_callback: false,
                arg_snapshot_len: pending.snapshot.arg_snapshot_len,
                arg_snapshot: pending.snapshot.arg_snapshot,
            })
        }
        ResumePumpPause::LpcWait => capture_lpc_wait_repark(
            pending.snapshot.dispatch,
            pending.snapshot.client,
            false,
            pending.snapshot.arg_snapshot_len,
            pending.snapshot.arg_snapshot,
        )
        .map(ProviderWaitPumpCompletion::LpcReparked)
        .unwrap_or(ProviderWaitPumpCompletion::Failed(0xC000_0001u32 as i32)),
        ResumePumpPause::Callback => ProviderWaitPumpCompletion::UserCallbackSuspended,
        ResumePumpPause::Completed => complete_resumed_dispatch(
            pending.snapshot.dispatch,
            pending.snapshot.client,
            false,
            pending.snapshot.arg_snapshot_len,
            pending.snapshot.arg_snapshot,
            pump,
        ),
        // #676 and #628 own these; until then the raw pump and its Reply stay retained.
        retained @ (ResumePumpPause::RootIngress | ResumePumpPause::NestedRestore
            | ResumePumpPause::NestedChildReady | ResumePumpPause::NestedChildQuarantined
            | ResumePumpPause::NestedRestoreQuarantined) => {
            return ReceivePumpCompletion::PauseRetained(retained, pump, channel, callback_transfer);
        }
        // A deferred service has no labelled request to repark; its raw pump and Reply stay
        // retained for good.
        deferred @ ResumePumpPause::ServiceDeferred => {
            return ReceivePumpCompletion::PauseRetained(deferred, pump, channel, callback_transfer);
        }
        // Returned above, before the dispatch return was captured.
        ResumePumpPause::CaptureRefused | ResumePumpPause::ServiceWait | ResumePumpPause::Receive
            | ResumePumpPause::GuiCopyoutPending =>
            unreachable!("an early resumed pause reached the classified match"),
        // The pump hit a wall: whether its Reply was delivered is unknown, so the raw
        // pump and Reply stay retained for good. This is the wall's owner.
        wall @ ResumePumpPause::Wall => {
            return ReceivePumpCompletion::PauseRetained(wall, pump, channel, callback_transfer);
        }
    };
    ReceivePumpCompletion::Restored(completion, callback_transfer)
}

/// Continue a root-parked win32k syscall after its exact external service Reply and lane
/// transition have been acknowledged. The saved request is never sent a second time.
static CALLBACK_SERVICE_WAIT_RESUME_TRACES: AtomicU64 = AtomicU64::new(0);

/// Bounded evidence of how a service wait that carries a callback token left its one resume.
/// Outcome: 1 completed, 2 provider wait, 3 LPC wait, 4 callback, 5 service wait again,
/// 6 receive, 7 refused or retained, 8 failed, 9 nested source deferred.
pub(crate) unsafe fn trace_callback_service_wait_resumed(
    dispatch: nt_user_callback::DispatchContext,
    client: Win32kClientContext,
    service_token: u64,
    callback_token: u64,
    completion: &ServiceWaitPumpCompletion,
) {
    use ProviderWaitPumpCompletion as Provider;
    let sample = CALLBACK_SERVICE_WAIT_RESUME_TRACES.fetch_add(1, Ordering::Relaxed) + 1;
    if sample > 32 && !sample.is_power_of_two() { return; }
    let outcome = match completion {
        ServiceWaitPumpCompletion::Restored(Provider::Completed(_)) => 1,
        ServiceWaitPumpCompletion::Restored(Provider::Reparked(_)) => 2,
        ServiceWaitPumpCompletion::Restored(Provider::LpcReparked(_)) => 3,
        ServiceWaitPumpCompletion::Restored(Provider::UserCallbackSuspended) => 4,
        ServiceWaitPumpCompletion::ServiceReparked(_)
        | ServiceWaitPumpCompletion::Restored(Provider::ServiceReparked(_)) => 5,
        ServiceWaitPumpCompletion::ReceiveReparked(_)
        | ServiceWaitPumpCompletion::Restored(Provider::ReceiveReparked(_)) => 6,
        ServiceWaitPumpCompletion::CaptureRefused(..)
        | ServiceWaitPumpCompletion::Restored(Provider::CaptureRefused(..))
        | ServiceWaitPumpCompletion::Restored(Provider::RetainedFailure(..)) => 7,
        ServiceWaitPumpCompletion::Restored(Provider::Failed(_)) => 8,
        ServiceWaitPumpCompletion::Restored(Provider::NestedSourceDeferred) => 9,
        ServiceWaitPumpCompletion::ResumeRefused(_) => 10,
        ServiceWaitPumpCompletion::Fenced => 11,
        ServiceWaitPumpCompletion::PauseRetained(..) => 12,
        ServiceWaitPumpCompletion::GuiCopyoutPending(..) => 13,
    };
    print_str(b"[callback-return-service-wait] stage=resumed sample/dispatch/ssn/pi/tid/lane/service-token/callback-token/outcome=");
    for value in [sample, dispatch.dispatch_id, dispatch.ssn, client.pi as u64, client.tid,
        u64::from(dispatch.lane.index), service_token, callback_token, outcome] {
        print_str(b"/");
        crate::print_hex_u64(value);
    }
    print_str(b"\n");
}

#[inline(never)]
pub(crate) unsafe fn resume_suspended_service_wait_component(
    mut pending: PendingServiceWaitDispatch,
) -> ServiceWaitPumpCompletion {
    let nested = pending.snapshot.callback_token.is_some();
    // Authenticate before selecting a client window or restoring the shared page, so a stale
    // continuation is refused with no effect on the provider or any other client.
    if let Err(status) = crate::spawn_hosts::service_wait_continuation_authority(
        &pending.snapshot.channel, &pending.snapshot.pump,
    ) {
        static SERVICE_REFUSALS: AtomicU64 = AtomicU64::new(0);
        if SERVICE_REFUSALS.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[service-wait-resume] stage=refused pi/tid/dispatch/status=");
            print_u64(pending.snapshot.client.pi as u64); print_str(b"/"); print_u64(pending.snapshot.client.tid);
            print_str(b"/"); print_u64(pending.snapshot.dispatch.dispatch_id);
            print_str(b"/0x"); print_hex(status);
            print_str(b"\n");
        }
        return ServiceWaitPumpCompletion::ResumeRefused(status as i32);
    }
    let (selected, restored) = match pending.direct_page_restore {
        DirectSourcePageRestore::None => select_and_restore_shared_resume_snapshot(
            pending.snapshot.shared_resume, pending.snapshot.dispatch, pending.snapshot.client,
        ),
        DirectSourcePageRestore::Applied(_) => {
            if !crate::service_sec_image::direct_source_page::restored_page_is_current(pending) {
                return ServiceWaitPumpCompletion::Fenced;
            }
            // The one-shot direct restore is consumed by this actual continuation entry.
            // Any later repark captures a new physical page and must restore it separately.
            pending.direct_page_restore = DirectSourcePageRestore::None;
            (true, true)
        }
        DirectSourcePageRestore::InFlight(_) => return ServiceWaitPumpCompletion::Fenced,
    };
    if !restored {
        static SERVICE_RESTORE_FAILURES: AtomicU64 = AtomicU64::new(0);
        if SERVICE_RESTORE_FAILURES.fetch_add(1, Ordering::Relaxed) < 8 {
            print_str(b"[service-wait-resume] stage=restore selected/restored/pi/tid/dispatch=");
            print_u64(selected as u64); print_str(b"/"); print_u64(restored as u64);
            print_str(b"/"); print_u64(pending.snapshot.client.pi as u64);
            print_str(b"/"); print_u64(pending.snapshot.client.tid);
            print_str(b"/"); print_u64(pending.snapshot.dispatch.dispatch_id);
            print_str(b"\n");
        }
        return ServiceWaitPumpCompletion::Restored(ProviderWaitPumpCompletion::Failed(
            nt_process::STATUS_INVALID_PARAMETER as i32,
        ));
    }
    let channel = pending.snapshot.channel;
    let previous = core::ptr::read(core::ptr::addr_of!(USER_CALLBACK_CURRENT_DISPATCH));
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        pending.snapshot.dispatch,
    );
    let result = crate::spawn_hosts::component_pump_continue_service_wait(
        &channel, &pending.snapshot.pump,
    );
    core::ptr::write(
        core::ptr::addr_of_mut!(USER_CALLBACK_CURRENT_DISPATCH),
        previous,
    );
    let pump = match result {
        Ok(pump) => pump,
        Err(status) => {
            static SERVICE_CONTINUE_FAILURES: AtomicU64 = AtomicU64::new(0);
            if SERVICE_CONTINUE_FAILURES.fetch_add(1, Ordering::Relaxed) < 8 {
                print_str(b"[service-wait-resume] stage=continue pi/tid/dispatch/status=");
                print_u64(pending.snapshot.client.pi as u64); print_str(b"/"); print_u64(pending.snapshot.client.tid);
                print_str(b"/"); print_u64(pending.snapshot.dispatch.dispatch_id);
                print_str(b"/0x"); print_hex(status);
                print_str(b"\n");
            }
            return ServiceWaitPumpCompletion::Restored(
                ProviderWaitPumpCompletion::Failed(status as i32),
            );
        }
    };
    classify_resumed_service_wait(&pending, pump, channel, nested)
}

/// Classify one returned ServiceWait pump. Each repark builds its next wait in its own frame,
/// so the large variants never share the caller's (#703).
#[inline(never)]
unsafe fn classify_resumed_service_wait(
    pending: &PendingServiceWaitDispatch,
    mut pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
    nested: bool,
) -> ServiceWaitPumpCompletion {
    use nt_user_host::pump_pause::ResumePumpPause;
    let pause = pump.pause().resumed();
    // #671: a GUI copyout keeps its exact page until the GUI copyout owner has captured it,
    // as the initial dispatch does; the owner then parks the page. A nested frame keeps its
    // callback context through the owner's resumed origin.
    let gui_owned = pause == ResumePumpPause::GuiCopyoutPending;
    if !gui_owned {
        settle_service_wait_pump_page(pending.snapshot.dispatch, pending.snapshot.client, &pump,
            b"service-wait-resume");
    }
    if gui_owned {
        return ServiceWaitPumpCompletion::GuiCopyoutPending(pump, channel);
    }
    match pause {
        ResumePumpPause::CaptureRefused => {
            return ServiceWaitPumpCompletion::CaptureRefused(*pending, pump, channel);
        }
        ResumePumpPause::ServiceWait => return service_wait_reparked(pending, pump, channel),
        ResumePumpPause::Receive => return service_wait_receive_reparked(pending, pump, channel),
        _ => {}
    }
    pump.dispatch_return = capture_win32k_dispatch_return(
        pump.dispatch_return_receipt,
        pending.snapshot.dispatch.dispatch_id,
        pending.snapshot.dispatch.ssn,
        pump.result,
        pump.completed,
    );
    retire_win32k_on_wall(&pump);
    let completion = match pause {
        ResumePumpPause::ProviderWait => {
            let request = pump.provider_wait_request.expect("classified provider wait");
            let client = pending.snapshot.client;
            let expected_owner = if win32k_client_context_is_admitted(client)
                && client.logical_caller.is_some()
            {
                crate::current_win32k_provider_domain().map(|provider|
                    nt_provider_wait::ProviderWaitOwner {
                        provider_domain: provider.domain,
                        provider_generation: provider.generation,
                        dispatch_id: pending.snapshot.dispatch.dispatch_id,
                        caller: nt_provider_wait::SuspensionCaller::Hosted(
                            nt_provider_wait::SuspensionHostedClient {
                                client_pi: client.pi,
                                client_generation: client.generation,
                                client_tid: client.tid,
                                client_badge: client.badge,
                            },
                        ),
                    })
            } else {
                None
            };
            let owner_matches = request.validate().is_ok()
                && request.header.owner().is_some()
                && request.header.owner() == expected_owner;
            let next = PendingProviderWaitDispatch {
                request,
                dispatch: pending.snapshot.dispatch,
                client: pending.snapshot.client,
                shared_resume: owner_matches.then(||
                    try_capture_exact_shared_resume_snapshot(
                        pending.snapshot.dispatch, pending.snapshot.client,
                    )).flatten(),
                nested_user_callback: nested,
                arg_snapshot_len: pending.snapshot.arg_snapshot_len,
                arg_snapshot: pending.snapshot.arg_snapshot,
            };
            if owner_matches {
                ProviderWaitPumpCompletion::Reparked(next)
            } else {
                print_str(b"[service-wait-provider-owner] foreign or invalid labelled request retained\n");
                ProviderWaitPumpCompletion::RetainedFailure(
                    next, nt_process::STATUS_INVALID_PARAMETER as i32,
                )
            }
        }
        ResumePumpPause::LpcWait => capture_lpc_wait_repark(
            pending.snapshot.dispatch,
            pending.snapshot.client,
            nested,
            pending.snapshot.arg_snapshot_len,
            pending.snapshot.arg_snapshot,
        )
        .map(ProviderWaitPumpCompletion::LpcReparked)
        .unwrap_or(ProviderWaitPumpCompletion::Failed(0xC000_0001u32 as i32)),
        ResumePumpPause::Callback => ProviderWaitPumpCompletion::UserCallbackSuspended,
        ResumePumpPause::Completed => complete_resumed_dispatch(
            pending.snapshot.dispatch,
            pending.snapshot.client,
            nested,
            pending.snapshot.arg_snapshot_len,
            pending.snapshot.arg_snapshot,
            pump,
        ),
        // #676 and #628 own these; until then the raw pump and its Reply stay retained.
        retained @ (ResumePumpPause::RootIngress | ResumePumpPause::NestedRestore
            | ResumePumpPause::NestedChildReady | ResumePumpPause::NestedChildQuarantined
            | ResumePumpPause::NestedRestoreQuarantined) => {
            return ServiceWaitPumpCompletion::PauseRetained(retained, pump, channel);
        }
        // The pump hit a wall: whether its Reply was delivered is unknown, so the raw
        // pump and Reply stay retained for good. This is the wall's owner.
        // A deferred service has no labelled request to repark; its raw pump and Reply stay
        // retained for good.
        deferred @ ResumePumpPause::ServiceDeferred => {
            return ServiceWaitPumpCompletion::PauseRetained(deferred, pump, channel);
        }
        // Returned above, before the dispatch return was captured.
        ResumePumpPause::CaptureRefused | ResumePumpPause::ServiceWait | ResumePumpPause::Receive
            | ResumePumpPause::GuiCopyoutPending =>
            unreachable!("an early resumed pause reached the classified match"),
        wall @ ResumePumpPause::Wall => {
            return ServiceWaitPumpCompletion::PauseRetained(wall, pump, channel);
        }
    };
    ServiceWaitPumpCompletion::Restored(completion)
}

#[inline(never)]
unsafe fn service_wait_reparked(
    pending: &PendingServiceWaitDispatch,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
) -> ServiceWaitPumpCompletion {
    let yielded = pump.service_wait_yield.expect("classified service wait");
    ServiceWaitPumpCompletion::ServiceReparked(PendingServiceWaitDispatch {
        direct_page_restore: DirectSourcePageRestore::None,
        yielded,
        snapshot: SuspendedPumpSnapshot {
            pump, channel, callback_token: pending.snapshot.callback_token,
            shared_resume: capture_shared_resume_snapshot(pending.snapshot.dispatch, pending.snapshot.client),
            ..pending.snapshot
        },
    })
}

#[inline(never)]
unsafe fn service_wait_receive_reparked(
    pending: &PendingServiceWaitDispatch,
    pump: crate::spawn_hosts::PumpResult,
    channel: crate::spawn_hosts::PumpChannel,
) -> ServiceWaitPumpCompletion {
    let yielded = pump.receive_yield().expect("classified Receive");
    ServiceWaitPumpCompletion::ReceiveReparked(PendingReceiveDispatch {
        yielded,
        snapshot: SuspendedPumpSnapshot {
            pump, channel,
            dispatch: pending.snapshot.dispatch,
            client: pending.snapshot.client,
            callback_token: pending.snapshot.callback_token,
            shared_resume: yielded.shared_resume,
            arg_snapshot_len: pending.snapshot.arg_snapshot_len,
            arg_snapshot: pending.snapshot.arg_snapshot,
        },
    })
}
