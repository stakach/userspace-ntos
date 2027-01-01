//! Root owner of the WDDM bridge interface's cross-domain routes from win32k into its provider.
//!
//! `IOCTL_WDDM_BRIDGE_QUERY_INTERFACE` returns provider function pointers. Before that output
//! leaves the root, [`project_query_interface`] proves every pointer is code of the provider
//! that owns the target device, rewrites each to a win32k-domain entry
//! (`win32k_subsystem::wddm_bridge`), and records one binding for win32k's exact domain identity.
//! A routed entry reaches [`service`], which calls the recorded provider RVA on a provider export
//! worker owned by the (provider, win32k) pair. Caller pointers are staged in that worker's marshal
//! window and copied back only after a reusable completion.

use super::*;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use nt_component_suspension::peer_registry::PeerRoute;
use nt_hosted_runtime::{
    classify_hosted_caller_arguments, hosted_wddm_bridge_send_ioctl_marshal_policy,
    HostedCallerArgument,
};
use nt_io_manager::wddm_bridge_interface::{
    project_bridge_interface, BridgeBindings, BridgeCallerIdentity, BridgeProjectionError,
    BridgeProviderIdentity, BridgeResolveError, WDDM_BRIDGE_SEND_IOCTL_SLOT,
};

/// Root-only: win32k reaches these rows only through [`service`].
static mut BINDINGS: BridgeBindings = BridgeBindings::new();
static TRACES: AtomicU64 = AtomicU64::new(0);
const TRACE_LIMIT: u64 = 64;

unsafe fn bindings() -> &'static mut BridgeBindings {
    &mut *core::ptr::addr_of_mut!(BINDINGS)
}

pub(in crate::driver_launch) enum ProjectionResult {
    Projected,
    /// No room for the binding; nothing was rewritten.
    Retry,
    /// The query completes with this status and no output.
    Refused(i32),
}

fn caller_identity(route: PeerRoute) -> Option<BridgeCallerIdentity> {
    let source = unsafe { runtime::physical_source(route) }.ok()?;
    let runtime::PhysicalDomain::Provider { domain, .. } = source.domain else { return None };
    (crate::current_win32k_provider_domain() == Some(domain))
        .then_some(BridgeCallerIdentity { domain: domain.domain, generation: domain.generation })
}

unsafe fn provider_identity(singleton: HostedProviderSingleton) -> BridgeProviderIdentity {
    BridgeProviderIdentity {
        instance: singleton.instance,
        domain_id: singleton.owner_domain.domain_id.raw(),
        domain_cookie: singleton.owner_domain.cookie,
        publication_cookie: singleton.provider_publication_cookie,
    }
}

/// The live singleton for a recorded provider publication, or none once it has retired.
unsafe fn live_singleton(provider: BridgeProviderIdentity) -> Option<HostedProviderSingleton> {
    let (_, singleton) = find_hosted_provider_singleton_by_cookie(provider.publication_cookie)?;
    (provider_identity(singleton) == provider).then_some(singleton)
}

/// Project a successful query for the win32k lane `route`. `device_id` is the IOCTL's target.
pub(in crate::driver_launch) unsafe fn project_query_interface(
    route: PeerRoute,
    device_id: u64,
    output: &mut [u8],
) -> ProjectionResult {
    let refuse = |stage: &[u8], status: i32| {
        print_str(b"[wddm-bridge] refused stage=");
        print_str(stage);
        print_str(b" status=0x");
        print_hex(status as u32);
        print_str(b"\n");
        ProjectionResult::Refused(status)
    };
    let Some(caller) = caller_identity(route) else {
        return refuse(b"caller", STATUS_INVALID_HANDLE);
    };
    let Some((instance_index, inst, _)) = hosted_driver_device_route_by_device_id(device_id)
    else {
        return refuse(b"device", STATUS_DEVICE_NOT_READY);
    };
    let domain = instance_domain_identity(inst);
    let Some(singleton) = hosted_provider_singletons().and_then(|rows| {
        rows.iter().copied().find(|row| {
            row.present && row.instance == instance_index && Some(row.owner_domain) == domain
        })
    }) else {
        return refuse(b"provider", STATUS_NOT_SUPPORTED);
    };
    if !matches!(
        plan_hosted_provider_import_binding(Some(hosted_provider_domain_descriptor(singleton)), 0),
        Ok(HostedProviderImportBinding::ProviderDomainCall(_))
    ) {
        return refuse(b"provider-domain", STATUS_NOT_SUPPORTED);
    }
    if bindings().reserve().is_err() {
        return ProjectionResult::Retry;
    }
    let projection = match project_bridge_interface(
        output,
        singleton.run_va,
        singleton.image_len as u64,
        |rva| executable_extent(singleton, rva).is_some(),
        crate::win32k_subsystem::wddm_bridge::entry,
    ) {
        Ok(projection) => projection,
        Err(BridgeProjectionError::Length) => return refuse(b"length", STATUS_INVALID_PARAMETER),
        Err(BridgeProjectionError::SlotOutsideProvider { slot }) => {
            print_str(b"[wddm-bridge] slot outside provider code slot=");
            print_u64(slot as u64);
            print_str(b"\n");
            return refuse(b"slot", STATUS_INVALID_PARAMETER);
        }
    };
    if bindings().publish(caller, provider_identity(singleton), projection).is_err() {
        // Room was reserved above.
        crate::provider_bugcheck::report(0xc4, [0x5744_444d, device_id, 0, 1]);
    }
    print_str(b"[wddm-bridge] projected provider=");
    print_str(singleton.provider.as_bytes());
    print_str(b" cookie=");
    print_u64(singleton.provider_publication_cookie);
    print_str(b" slots=");
    print_u64(projection.present_slots() as u64);
    print_str(b" send-ioctl-rva=0x");
    print_hex(projection.provider_rva(WDDM_BRIDGE_SEND_IOCTL_SLOT).unwrap_or(0) as u32);
    print_str(b"\n");
    ProjectionResult::Projected
}

/// A provider publication is retiring: its routes are gone before its domain can be reused.
pub(in crate::driver_launch) unsafe fn retire_provider(domain: HostedDomainIdentity) {
    let dropped = bindings().retire_provider(domain.domain_id.raw(), domain.cookie);
    if dropped != 0 {
        print_str(b"[wddm-bridge] retired bindings=");
        print_u64(dropped as u64);
        print_str(b"\n");
    }
}

unsafe fn trace(phase: &[u8], slot: u64, rva: u64, args: &[u64], result: u64) {
    if TRACES.fetch_add(1, Ordering::Relaxed) >= TRACE_LIMIT {
        return;
    }
    print_str(b"[provider-export] ");
    print_str(phase);
    print_str(b" dependent=win32k slot=");
    print_u64(slot);
    print_str(b" rva=0x");
    print_hex(rva as u32);
    print_str(b" args=");
    for (index, arg) in args.iter().enumerate() {
        if index != 0 {
            print_str(b",");
        }
        print_hex64(*arg);
    }
    if phase == b"done" {
        print_str(b" result=0x");
        print_hex64(result);
    }
    print_str(b"\n");
}

unsafe fn reject(stage: &[u8], slot: u64, status: i32) -> (i32, u64) {
    if TRACES.fetch_add(1, Ordering::Relaxed) < TRACE_LIMIT {
        print_str(b"[provider-export] reject dependent=win32k slot=");
        print_u64(slot);
        print_str(b" stage=");
        print_str(stage);
        print_str(b" status=0x");
        print_hex(status as u32);
        print_str(b"\n");
    }
    (status, 0)
}

/// The status argument of `SendIoctl`.
const SEND_IOCTL_STATUS: usize = 5;
static FAILED_REQUESTS: AtomicU64 = AtomicU64::new(0);
const FAILED_REQUEST_LIMIT: u64 = 32;

/// A request that the provider took and answered with an error, which the Boolean result hides.
unsafe fn trace_failed_request(tail: &BridgeTail) {
    let Some((_, status)) = &tail.targets[SEND_IOCTL_STATUS] else { return };
    let (code, status) = (tail.caller_args[0], read_volatile(*status as *const i32));
    if status >= 0 || FAILED_REQUESTS.fetch_add(1, Ordering::Relaxed) >= FAILED_REQUEST_LIMIT {
        return;
    }
    print_str(b"[wddm-bridge] request failed code=0x");
    print_hex(code as u32);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
}

/// One routed bridge call from the exact physical win32k lane: `(status, provider result)`.
/// `entry_rsp` is the entry's stack pointer; the caller's arguments start at `entry_rsp + 8`.
pub(crate) unsafe fn service(
    ch: &crate::spawn_hosts::PumpChannel,
    reply_cap: u64,
    badge: u64,
    mi: u64,
    [slot, entry_rsp, spare0, spare1]: [u64; 4],
) -> Option<(i32, u64)> {
    let expected_mi = (crate::win32k_subsystem::W32_WDDM_BRIDGE_LABEL << 12) | 4;
    let (route, dispatch, caller) = match crate::service_sec_image::
        authenticate_win32k_service_request(ch, reply_cap, badge, mi, expected_mi)
    {
        Ok(authenticated) => authenticated,
        Err(status) => return Some(reject(b"authentication", slot, status as i32)),
    };
    if crate::provider_service_ingress::physical_win32k_provider(ch, route, dispatch).is_err() {
        return Some(reject(b"physical-lane", slot, STATUS_INVALID_HANDLE));
    }
    if spare0 != 0 || spare1 != 0 {
        return Some(reject(b"spare", slot, STATUS_INVALID_PARAMETER));
    }
    // Hold the continuation row before anything is entered (#420).
    let service_slot = match crate::driver_launch::reserve_service_slot() {
        Ok(service_slot) => service_slot,
        Err(status) => return Some(reject(b"service-slot", slot, status)),
    };
    let Some(win32k) = caller_identity(route) else {
        return Some(reject(b"caller", slot, STATUS_INVALID_HANDLE));
    };
    let Ok(slot_index) = usize::try_from(slot) else {
        return Some(reject(b"slot", slot, STATUS_INVALID_PARAMETER));
    };
    let not_connected = nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw();
    let target = match bindings().resolve(win32k, slot_index,
        |provider| live_singleton(provider).is_some())
    {
        Ok(target) => target,
        Err(BridgeResolveError::NoBinding) => return Some(reject(b"binding", slot, not_connected)),
        Err(BridgeResolveError::ProviderRetired) => return Some(reject(b"retired", slot, not_connected)),
        Err(BridgeResolveError::Unrouted) => return Some(reject(b"unrouted", slot, STATUS_NOT_SUPPORTED)),
        Err(BridgeResolveError::AbsentSlot) => {
            return Some(reject(b"absent", slot, STATUS_INVALID_PARAMETER))
        }
    };
    let policy = match slot_index {
        WDDM_BRIDGE_SEND_IOCTL_SLOT => hosted_wddm_bridge_send_ioctl_marshal_policy(),
        _ => return Some(reject(b"policy-slot", slot, STATUS_NOT_SUPPORTED)),
    };
    let Some(singleton) = live_singleton(target.provider) else {
        return Some(reject(b"singleton", slot, not_connected));
    };
    if !matches!(
        plan_hosted_provider_import_binding(Some(hosted_provider_domain_descriptor(singleton)),
            target.provider_rva),
        Ok(HostedProviderImportBinding::ProviderDomainCall(_))
    ) {
        return Some(reject(b"provider-domain", slot, STATUS_DEVICE_NOT_READY));
    }
    let Some(provider_inst) = instance(singleton.instance) else {
        return Some(reject(b"provider-instance", slot, STATUS_DEVICE_NOT_READY));
    };

    // Every argument is in the caller frame: the entry spilled rcx/rdx/r8/r9 into its home space.
    let argument_bytes = policy.argument_count as u64 * 8;
    let Some(frame) = entry_rsp.checked_add(8).and_then(|frame| {
        crate::win32k_glue::win32k_stack_alias_for_route(route, frame, argument_bytes)
    }) else {
        return Some(reject(b"frame", slot, STATUS_ACCESS_VIOLATION));
    };
    let mut args = [0u64; HOSTED_PROVIDER_EXPORT_ARG_CAP];
    for (index, arg) in args.iter_mut().take(policy.argument_count as usize).enumerate() {
        *arg = read_volatile((frame + index as u64 * 8) as *const u64);
    }
    let classified = match classify_hosted_caller_arguments(policy, &args) {
        Ok(classified) => classified,
        Err(_) => return Some(reject(b"policy", slot, STATUS_NOT_SUPPORTED)),
    };

    let Some(owner) = HostedProviderObjectOwner::new(
        singleton.owner_domain.domain_id.raw(), singleton.owner_domain.cookie,
        win32k.domain, win32k.generation)
    else {
        return Some(reject(b"owner", slot, STATUS_INVALID_HANDLE));
    };
    let dependent = hosted_provider_export_lane::Caller::Win32k(
        nt_provider_wait::ProviderDomainIdentity { domain: win32k.domain, generation: win32k.generation });

    // Register the exact caller and Reply before worker startup or pool capture. The worker's
    // queued construction runs at the outer root boundary; this tail only waits for its exact
    // provider/dependent row and enters the export once the worker is physically ready.
    let step = ServiceStep::WddmBridge(WddmBridgeStep::Admission(WddmAdmission {
        route, provider_binding: target.provider, dependent, owner,
        provider_rva: target.provider_rva, entry_rsp, caller,
        policy, args, classified, singleton, provider_inst, slot,
    }));
    use runtime::nested::ServiceParkOutcome;
    let parked = match runtime::nested::park_current_service() {
        ServiceParkOutcome::Parked(parent) => parent,
        ServiceParkOutcome::NoRunningLane =>
            return Some(reject(b"no-running-lane", slot, STATUS_INVALID_HANDLE)),
        ServiceParkOutcome::RefusedNoEffect(_) =>
            return Some(reject(b"park-refused", slot, STATUS_INSUFFICIENT_RESOURCES)),
        // The physical park owns the original Call and Reply. Its uncertain effect is fenced;
        // sending any status here would misrepresent that ownership.
        ServiceParkOutcome::Retained(_) => return None,
    };
    match component_scheduler::service_continuation::register_parked_tail(
        service_slot, parked, step,
    ) {
        Ok(()) => Some((nt_status::NtStatus::PENDING.raw(), 0)),
        Err((parent, step)) => {
            component_scheduler::service_continuation::fence_unregistered_tail(parent, step);
            None
        }
    }
}

/// Exact WDDM service state: capture before entry, await one entered export, then write back
/// its returned result. Every transition stays in the parked caller's single continuation row.
pub(crate) enum WddmBridgeStep {
    Admission(WddmAdmission),
    Awaiting { finish: ExportFinish, tail: BridgeTail },
    /// A stopped provider cannot produce an export result. Keep its physical parent and
    /// the entire caller write-back in the service row's fenced tail, without a Reply.
    Walled { _kept: component_scheduler::service_continuation::KeptPump,
        _finish: ExportFinish, _tail: BridgeTail },
    Returned { result: Result<u64, i32>, tail: BridgeTail },
}

pub(crate) enum WddmBridgeProgress {
    Reply((i32, u64)),
    Retry(WddmBridgeStep),
    Fence(WddmBridgeStep),
    Again(WddmBridgeStep, component_scheduler::HostedPumpRestore),
}

struct WddmAdmission {
    route: PeerRoute,
    provider_binding: BridgeProviderIdentity,
    dependent: hosted_provider_export_lane::Caller,
    owner: HostedProviderObjectOwner,
    provider_rva: u64,
    entry_rsp: u64,
    caller: nt_process::native_handle::NativeHandleCaller,
    policy: HostedProviderExportMarshalPolicy,
    args: [u64; HOSTED_PROVIDER_EXPORT_ARG_CAP],
    classified: [HostedCallerArgument; HOSTED_PROVIDER_EXPORT_ARG_CAP],
    singleton: HostedProviderSingleton,
    provider_inst: DriverInstance,
    slot: u64,
}

impl WddmBridgeStep {
    pub(crate) unsafe fn drive_without_pump(self) -> WddmBridgeProgress {
        match self {
            Self::Admission(admission) => admission.enter(),
            Self::Returned { result, tail } => tail.try_finish(result),
            Self::Awaiting { .. } | Self::Walled { .. } => WddmBridgeProgress::Fence(self),
        }
    }

    pub(crate) unsafe fn finish_pump(self, pump: crate::spawn_hosts::PumpResult)
        -> WddmBridgeProgress
    {
        match self {
            Self::Awaiting { finish, tail } => tail.try_finish(finish.finish(pump)),
            _ => WddmBridgeProgress::Fence(self),
        }
    }
}

impl WddmAdmission {
    unsafe fn enter(self) -> WddmBridgeProgress {
        use crate::win32k_subsystem::RootPoolError;
        use super::hosted_kernel_win32k_source_ioctl::Target;
        // The retained tail has the only Reply owner. Recheck the publication before requesting
        // startup, since the provider may have retired while this caller was parked.
        if live_singleton(self.provider_binding).is_none() {
            return WddmBridgeProgress::Reply(reject(b"provider-retired", self.slot,
                nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw()));
        }
        use hosted_provider_export_lane::PrepareState;
        match hosted_provider_export_lane::prepare(self.singleton.instance, self.dependent,
            self.owner, self.singleton.provider_publication_cookie)
        {
            Ok(PrepareState::Ready) => {}
            Ok(PrepareState::Pending) =>
                return WddmBridgeProgress::Retry(WddmBridgeStep::Admission(self)),
            Ok(PrepareState::Fenced) =>
                return WddmBridgeProgress::Fence(WddmBridgeStep::Admission(self)),
            Err(status) => return WddmBridgeProgress::Reply(reject(b"worker-prepare", self.slot,
                status.raw())),
        }
        let Some(selection) = hosted_provider_export_lane::select(self.singleton.instance,
            self.dependent, self.owner, self.singleton.provider_publication_cookie)
        else {
            // Ready was observed on this exact row; losing its physical route is uncertain,
            // not permission to reconstruct the worker or answer the retained caller.
            return WddmBridgeProgress::Fence(WddmBridgeStep::Admission(self));
        };
        let Some(window) = HostedProviderMarshalWindow::new(
            selection.component_shared.checked_add(SH_PROVIDER_EXPORT_MARSHAL_BASE).unwrap_or(0),
            selection.executive_shared.checked_add(SH_PROVIDER_EXPORT_MARSHAL_BASE).unwrap_or(0),
            SH_PROVIDER_EXPORT_MARSHAL_BYTES,
        ) else {
            return WddmBridgeProgress::Reply(reject(b"window", self.slot,
                STATUS_INVALID_PARAMETER));
        };
        let mut captured: [Option<(Target, u64)>; HOSTED_PROVIDER_EXPORT_ARG_CAP] =
            Default::default();
        // Capture and check all caller ranges before copying into the worker window. A Busy
        // refusal leaves the whole admission intact, with no provider entry or reply.
        for (index, argument) in self.classified.iter().enumerate() {
            let HostedCallerArgument::Buffer { address, bytes, .. } = *argument else { continue };
            if bytes == 0 { continue; }
            let target = match Target::try_capture(self.route, address, bytes) {
                Ok(Some(target)) => target,
                Ok(None) | Err(RootPoolError::InvalidIdentity) =>
                    return WddmBridgeProgress::Reply(reject(b"caller-range", self.slot,
                        STATUS_ACCESS_VIOLATION)),
                Err(RootPoolError::InsufficientResources) =>
                    return WddmBridgeProgress::Reply(reject(b"caller-range", self.slot,
                        STATUS_INSUFFICIENT_RESOURCES)),
                Err(RootPoolError::BusyNoEffect) =>
                    return WddmBridgeProgress::Retry(WddmBridgeStep::Admission(self)),
                Err(RootPoolError::Indeterminate) =>
                    return WddmBridgeProgress::Fence(WddmBridgeStep::Admission(self)),
            };
            let caller_exec = match target.try_address_if_live(self.route) {
                Ok(Some(address)) if address != 0 => address,
                Ok(_) | Err(RootPoolError::InvalidIdentity) =>
                    return WddmBridgeProgress::Reply(reject(b"caller-range-live", self.slot,
                        STATUS_ACCESS_VIOLATION)),
                Err(RootPoolError::InsufficientResources) =>
                    return WddmBridgeProgress::Reply(reject(b"caller-range-live", self.slot,
                        STATUS_INSUFFICIENT_RESOURCES)),
                Err(RootPoolError::BusyNoEffect) =>
                    return WddmBridgeProgress::Retry(WddmBridgeStep::Admission(self)),
                Err(RootPoolError::Indeterminate) =>
                    return WddmBridgeProgress::Fence(WddmBridgeStep::Admission(self)),
            };
            captured[index] = Some((target, caller_exec));
        }
        let Self { route, provider_binding: _, dependent: _, owner: _, provider_rva, entry_rsp,
            caller, policy, mut args, classified, singleton, provider_inst, slot } = self;
        let caller_args = args;
        let mut state = ProviderMarshalState::empty();
        let mut targets: [Option<(Target, u64)>; HOSTED_PROVIDER_EXPORT_ARG_CAP] =
            Default::default();
        for (index, argument) in classified.iter().enumerate() {
            args[index] = match *argument {
                HostedCallerArgument::Scalar(value) => value,
                HostedCallerArgument::Null => 0,
                HostedCallerArgument::Buffer { bytes: 0, .. } => window.component_base,
                HostedCallerArgument::Buffer { bytes, copy_in, copy_out, .. } => {
                    let Some((target, caller_exec)) = captured[index].take() else {
                        return WddmBridgeProgress::Reply(reject(b"capture-lost", slot,
                            STATUS_ACCESS_VIOLATION));
                    };
                    let Some((provider_component, provider_exec)) =
                        provider_marshal_alloc(&mut state, window, bytes)
                    else {
                        return WddmBridgeProgress::Reply(reject(b"window-capacity", slot,
                            STATUS_INSUFFICIENT_RESOURCES));
                    };
                    if copy_in { copy_bytes(provider_exec, caller_exec, bytes); }
                    if copy_out {
                        if provider_marshal_add_copyout(&mut state, caller_exec, provider_exec,
                            bytes).is_none()
                        {
                            return WddmBridgeProgress::Reply(reject(b"copyouts", slot,
                                STATUS_INSUFFICIENT_RESOURCES));
                        }
                        targets[index] = Some((target, caller_exec));
                    }
                    provider_component
                }
            };
        }
        let argument_count = policy.argument_count as usize;
        trace(b"enter", slot, provider_rva, &caller_args[..argument_count], 0);
        let tail = BridgeTail { targets, route, policy, state, singleton, provider_inst, slot,
            provider_rva, caller_args, argument_count };
        match hosted_provider_export_lane::dispatch(selection, provider_rva, &args, entry_rsp, caller) {
            ExportDispatch::Refused(status) =>
                WddmBridgeProgress::Reply(reject(b"dispatch-refused", slot, status)),
            ExportDispatch::Returned(result) => tail.try_finish(result),
            ExportDispatch::RootTurn { finish, turn } =>
                WddmBridgeProgress::Again(WddmBridgeStep::Awaiting { finish, tail },
                    turn.into_retained_pump()),
            ExportDispatch::Kept(KeptExport { kept, finish }) => {
                match kept.into_continuing_pump() {
                    Ok(pump) => WddmBridgeProgress::Again(
                        WddmBridgeStep::Awaiting { finish, tail }, pump),
                    Err(kept) => match kept.into_walled_pump() {
                        // The current service row already owns the intercepted Reply and
                        // its step, so it can fence the whole stopped target directly.
                        Ok(pump) => WddmBridgeProgress::Again(
                            WddmBridgeStep::Awaiting { finish, tail }, pump),
                        Err(kept) => match kept.fence() {
                            component_scheduler::service_continuation::KeptFence::Result(_) =>
                                WddmBridgeProgress::Fence(
                                    WddmBridgeStep::Awaiting { finish, tail }),
                            component_scheduler::service_continuation::KeptFence::Walled(kept) =>
                                WddmBridgeProgress::Fence(WddmBridgeStep::Walled {
                                    _kept: kept, _finish: finish, _tail: tail,
                                }),
                        },
                    },
                }
            }
        }
    }
}

/// The caller write-back after the provider returned.
struct BridgeTail {
    targets: [Option<(super::hosted_kernel_win32k_source_ioctl::Target, u64)>;
        HOSTED_PROVIDER_EXPORT_ARG_CAP],
    route: nt_component_suspension::peer_registry::PeerRoute,
    policy: HostedProviderExportMarshalPolicy,
    state: ProviderMarshalState,
    singleton: HostedProviderSingleton,
    provider_inst: DriverInstance,
    slot: u64,
    provider_rva: u64,
    caller_args: [u64; HOSTED_PROVIDER_EXPORT_ARG_CAP],
    argument_count: usize,
}

impl BridgeTail {
    unsafe fn try_finish(self, dispatched: Result<u64, i32>) -> WddmBridgeProgress {
        use crate::win32k_subsystem::RootPoolError;
        let mut result = match dispatched {
            Ok(result) => result,
            // A failed guarded call can have native effects. The worker remains uncertain;
            // this exact caller, result and targets must remain fenced without a false Reply.
            Err(_) => return WddmBridgeProgress::Fence(WddmBridgeStep::Returned {
                result: dispatched, tail: self,
            }),
        };
        for (target, exec) in self.targets.iter().flatten() {
            match target.try_address_if_live(self.route) {
                Ok(Some(live)) if live == *exec => {}
                Err(RootPoolError::BusyNoEffect) =>
                    return WddmBridgeProgress::Retry(WddmBridgeStep::Returned {
                        result: dispatched, tail: self,
                    }),
                _ => return WddmBridgeProgress::Fence(WddmBridgeStep::Returned {
                    result: dispatched, tail: self,
                }),
            }
        }
        complete_provider_export_marshal(self.policy, &self.state, self.provider_rva,
            &mut result, false);
        trace(b"done", self.slot, self.provider_rva,
            &self.caller_args[..self.argument_count], result);
        trace_failed_request(&self);
        WddmBridgeProgress::Reply((STATUS_SUCCESS, result))
    }
}
