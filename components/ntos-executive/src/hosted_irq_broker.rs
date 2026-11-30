//! Root-owned driver for the private hosted-interrupt arena.
//!
//! The sibling component TCB never owns cross-lane authority. Root retains the physical interrupt,
//! connection rundown, and `KINTERRUPT::ActualLock` leases while this module drives the lane's
//! typed Dispatch/Service stack to an exact outer completion.

use super::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum HostedIrqRootDispatchOutcome {
    Completed(nt_hosted_runtime::HostedIrqArenaResult),
    DeferredBusy,
}

#[derive(Clone, Copy)]
struct HostedIrqLaneView {
    projection_instance: usize,
    identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    channel: crate::spawn_hosts::PumpChannel,
    badge: u64,
    arena_va: u64,
    shared_va: u64,
    cnode: u64,
}

impl HostedIrqLaneView {
    unsafe fn arena(self) -> &'static nt_hosted_runtime::HostedIrqArena {
        &*(self.arena_va as *const nt_hosted_runtime::HostedIrqArena)
    }
}

struct HostedIrqActiveLane {
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    owns_transaction: bool,
    parked_services: Vec<nt_hosted_runtime::HostedIrqArenaToken>,
}

#[derive(Clone, Copy)]
struct HostedIrqPreparedTarget {
    lane_index: usize,
    depth: u8,
    owns_transaction: bool,
}

struct HostedIrqRootSession {
    lanes: Vec<HostedIrqActiveLane>,
    call_frames: Vec<nt_hosted_runtime::HostedIrqCallFrame>,
    outer_lock: Option<InterruptActualLockLease>,
    dpc_grant: Option<(
        nt_hosted_runtime::HostedIrqLaneIdentity,
        nt_hosted_runtime::HostedIrqGrantIdentity,
    )>,
    dpc_resource: Option<HostedDpcResourceIdentity>,
    service_locks: Vec<InterruptActualLockLease>,
    class_acks: Vec<ClassCallbackAck>,
}

/// One begun arena service and its exact parent dispatch. The synchronous broker consumes this
/// value immediately today; keeping the route and Reply with the tokens makes the service step
/// movable without deriving authority from a later badge or a recycled arena slot.
#[derive(Clone, Copy)]
struct HostedIrqServiceStep {
    lane_index: usize,
    cursor: nt_hosted_runtime::HostedIrqServiceCursor,
    route: nt_component_suspension::peer_registry::PeerRoute,
    reply: u64,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
}

struct ClassCallbackAck {
    cookie: u64,
    lane: nt_hosted_runtime::HostedIrqLaneIdentity,
    token: nt_hosted_runtime::HostedIrqArenaToken,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    input: hosted_device_allocations::TemporaryPoolPin,
    output: hosted_irq_stack_lease::IrqStackLeaseId,
}

/// Bound a live keyboard delivery trace to the first 1024 class records. QMP acknowledgement
/// proves only host injection; this receipt proves the authenticated port record reached the
/// class callback and reports how many records kbdclass consumed in the same batch.
static KEYBOARD_CLASS_RECORD_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);

unsafe fn trace_keyboard_class_records(
    pin: &hosted_device_allocations::TemporaryPoolPin,
    start: u64,
    bytes: usize,
    consumed: u32,
) {
    const RECORD_BYTES: usize = 12; // KEYBOARD_INPUT_DATA
    let Some(source_offset) = start.checked_sub(pin.allocation().component_address) else {
        return;
    };
    for index in 0..bytes / RECORD_BYTES {
        if KEYBOARD_CLASS_RECORD_TRACE_COUNT.load(Ordering::Relaxed) >= 1024 {
            break;
        }
        let Some(offset) = source_offset.checked_add((index * RECORD_BYTES) as u64) else {
            break;
        };
        let mut record = [0u8; RECORD_BYTES];
        if hosted_device_allocations::copy_temporary_pool_pin(
            pin, offset, &mut record,
        ).is_err() {
            break;
        }
        let sequence = KEYBOARD_CLASS_RECORD_TRACE_COUNT.fetch_add(1, Ordering::Relaxed);
        if sequence >= 1024 {
            break;
        }
        let code = u16::from_le_bytes([record[2], record[3]]);
        let flags = u16::from_le_bytes([record[4], record[5]]);
        print_str(b"[kbd-class-record] sequence=");
        print_u64(sequence + 1);
        print_str(b" code=0x");
        print_hex(code as u32);
        print_str(b" flags=0x");
        print_hex(flags as u32);
        print_str(b" index=");
        print_u64(index as u64);
        print_str(b" batch=");
        print_u64((bytes / RECORD_BYTES) as u64);
        print_str(b" consumed=");
        print_u64(consumed as u64);
        print_str(b"\n");
    }
}

fn arena_status(error: nt_hosted_runtime::HostedIrqArenaError) -> nt_status::NtStatus {
    match error {
        nt_hosted_runtime::HostedIrqArenaError::Busy => nt_status::NtStatus::DEVICE_BUSY,
        nt_hosted_runtime::HostedIrqArenaError::Poisoned
        | nt_hosted_runtime::HostedIrqArenaError::Shutdown => nt_status::NtStatus::UNSUCCESSFUL,
        _ => nt_status::NtStatus::INVALID_DEVICE_REQUEST,
    }
}

fn service_result(status: i32, value: Option<u64>) -> nt_hosted_runtime::HostedIrqArenaResult {
    let mut result = nt_hosted_runtime::HostedIrqArenaResult {
        status,
        faulted: false,
        value_count: 0,
        values: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_RESULT_CAP],
    };
    if let Some(value) = value {
        result.value_count = 1;
        result.values[0] = value;
    }
    result
}

/// A completed service returning exactly `values`; its status is the driver-visible result.
fn values_result(status: i32, values: &[u64]) -> nt_hosted_runtime::HostedIrqArenaResult {
    let mut result = service_result(status, None);
    result.value_count = values.len() as u8;
    result.values[..values.len()].copy_from_slice(values);
    result
}

fn fatal_service_result(status: i32) -> nt_hosted_runtime::HostedIrqArenaResult {
    nt_hosted_runtime::HostedIrqArenaResult {
        status,
        faulted: true,
        value_count: 0,
        values: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_RESULT_CAP],
    }
}

unsafe fn lane_view(
    connection: HostedIrqConnection,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    lane_view_for_domain(
        connection.binding.projection_instance,
        connection.binding.projection_domain,
        connection.lane_generation,
    )
}

unsafe fn lane_view_for_domain(
    projection_instance: usize,
    domain: HostedDomainIdentity,
    lane_generation: u64,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    let lane = hosted_irq_lanes()
        .and_then(|lanes| {
            lanes.iter().find(|lane| {
                lane.projection_instance == projection_instance
                    && lane.domain == domain
                    && lane.identity.lane_generation == lane_generation
                    && lane.state == HostedIrqLaneState::Ready
            })
        })
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    if lane.cnode == 0
        || lane.exec_arena_va == 0
        || lane.exec_shared_va == 0
        || !lane.arena.iter().all(|leaf| leaf.exec_mapped)
        || !lane.shared.iter().all(|leaf| leaf.mapped && leaf.exec_mapped)
        || !lane.arg.iter().all(|leaf| leaf.mapped && leaf.exec_mapped)
        || !lane
            .stack
            .iter()
            .all(|leaf| leaf.mapped && leaf.exec_mapped)
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let inst = instance(lane.projection_instance)
        .filter(|inst| instance_domain_identity(*inst) == Some(lane.domain))
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    let channel = hosted_irq_lane_channel(lane, inst)
        .ok_or(nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    Ok(HostedIrqLaneView {
        projection_instance: lane.projection_instance,
        identity: lane.identity,
        channel,
        badge: lane.badge,
        arena_va: lane.exec_arena_va,
        shared_va: lane.exec_shared_va,
        cnode: lane.cnode,
    })
}

unsafe fn connection_for_service(
    lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
) -> Result<HostedIrqConnection, nt_status::NtStatus> {
    let connection = hosted_irq_connections()
        .and_then(|connections| {
            connections.iter().copied().find(|connection| {
                hosted_irq_connection_active(*connection)
                    && connection.grant == command.grant
                    && connection.binding.projection_domain.domain_id.raw()
                        == lane.identity.domain_id
                    && connection.binding.projection_domain.cookie == lane.identity.domain_cookie
                    && connection.lane_generation == lane.identity.lane_generation
            })
        })
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    validate_hosted_irq_actual_lock(connection)?;
    Ok(connection)
}

unsafe fn lane_has_connection_grant(
    lane: HostedIrqLaneView,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
) -> bool {
    hosted_irq_connections().is_some_and(|connections| {
        connections.iter().copied().any(|connection| {
            hosted_irq_connection_active(connection)
                && connection.grant == grant
                && connection.binding.projection_domain.domain_id.raw()
                    == lane.identity.domain_id
                && connection.binding.projection_domain.cookie == lane.identity.domain_cookie
                && connection.lane_generation == lane.identity.lane_generation
        })
    })
}

unsafe fn lane_has_service_grant(
    lane: HostedIrqLaneView,
    grant: nt_hosted_runtime::HostedIrqGrantIdentity,
) -> bool {
    if lane_has_connection_grant(lane, grant) {
        return true;
    }
    hosted_provider_domain_dependencies().is_some_and(|dependencies| {
        dependencies.iter().copied().any(|dependency| {
            hosted_provider_domain_dependency_is_live(dependency)
                && ((dependency.dependent_instance == lane.projection_instance
                    && dependency.dependent_domain.domain_id.raw() == lane.identity.domain_id
                    && dependency.dependent_domain.cookie == lane.identity.domain_cookie
                    && dependency.dependent_lane_generation == lane.identity.lane_generation
                    && dependency.dependent_grant == grant)
                    || (dependency.provider_instance == lane.projection_instance
                        && dependency.provider_domain.domain_id.raw() == lane.identity.domain_id
                        && dependency.provider_domain.cookie == lane.identity.domain_cookie
                        && dependency.provider_lane_generation == lane.identity.lane_generation
                        && dependency.provider_grant == grant))
        })
    })
}

unsafe fn provider_import_authority(
    source_lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    dpc_dispatch_grant: bool,
) -> Result<
    (
        HostedProviderDomainDependency,
        HostedIrqLaneView,
        HostedProviderDependencyDispatchLease,
    ),
    nt_status::NtStatus,
> {
    let dependency = hosted_provider_domain_dependencies()
        .and_then(|dependencies| {
            dependencies.iter().copied().find(|dependency| {
                hosted_provider_domain_dependency_is_live(*dependency)
                    && dependency.dependent_domain.domain_id.raw()
                        == source_lane.identity.domain_id
                    && dependency.dependent_domain.cookie == source_lane.identity.domain_cookie
                    && dependency.dependent_lane_generation
                        == source_lane.identity.lane_generation
                    && dependency.provider_domain.domain_id.raw() == command.target_domain_id
                    && dependency.provider_domain.cookie == command.target_domain_cookie
                    && dependency.provider_publication_cookie == command.authority_cookie
            })
        })
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    if command.grant != dependency.dependent_grant
        && !lane_has_connection_grant(source_lane, command.grant)
        && !dpc_dispatch_grant
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let (_, singleton) = find_hosted_provider_singleton_by_cookie(command.authority_cookie)
        .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    if singleton.instance != dependency.provider_instance
        || singleton.owner_domain != dependency.provider_domain
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let policy = loaded_pe_export_rva_marshal_policy(
        singleton.provider.as_str(),
        singleton.exec_va,
        singleton.image_len,
        command.service_id,
    )
    .or_else(|| hosted_provider_internal_rva_marshal_policy(singleton, command.service_id))
    .ok_or(nt_status::NtStatus::NOT_SUPPORTED)?;
    let _ = policy;
    match plan_hosted_provider_import_binding(
        Some(hosted_provider_domain_descriptor(singleton)),
        command.service_id,
    ) {
        Ok(HostedProviderImportBinding::ProviderDomainCall(_)) => {}
        Ok(HostedProviderImportBinding::PrivateDependencyRequired) => {
            return Err(nt_status::NtStatus::DEVICE_NOT_READY)
        }
        Err(_) => return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST),
    }
    let target_lane = lane_view_for_domain(
        dependency.provider_instance,
        dependency.provider_domain,
        dependency.provider_lane_generation,
    )?;
    let lease = acquire_hosted_provider_dependency_dispatch_lease(
        dependency.provider_instance,
        dependency.dependent_instance,
        dependency.provider_publication_cookie,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    Ok((dependency, target_lane, lease))
}

unsafe fn provider_callback_authority(
    source_lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    dpc_dispatch_grant: bool,
) -> Result<
    (
        HostedProviderCallbackRecord,
        HostedProviderDomainDependency,
        HostedIrqLaneView,
        HostedProviderDependencyDispatchLease,
    ),
    nt_status::NtStatus,
> {
    let record = hosted_provider_callback_record(command.service_id)
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
    let dependency = hosted_provider_domain_dependency_for_pair(
        record.provider_instance,
        record.dependent_instance,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    if record.provider_domain.domain_id.raw() != source_lane.identity.domain_id
        || record.provider_domain.cookie != source_lane.identity.domain_cookie
        || dependency.provider_lane_generation != source_lane.identity.lane_generation
        || (command.grant != dependency.provider_grant
            && !lane_has_connection_grant(source_lane, command.grant)
            && !dpc_dispatch_grant)
        || command.target_domain_id != record.dependent_domain.domain_id.raw()
        || command.target_domain_cookie != record.dependent_domain.cookie
        || command.authority_cookie != record.provider_publication_cookie
        || dependency.provider_publication_cookie != record.provider_publication_cookie
    {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let target_lane = lane_view_for_domain(
        dependency.dependent_instance,
        dependency.dependent_domain,
        dependency.dependent_lane_generation,
    )?;
    let lease = acquire_hosted_provider_dependency_dispatch_lease(
        dependency.provider_instance,
        dependency.dependent_instance,
        dependency.provider_publication_cookie,
    )
    .ok_or(nt_status::NtStatus::DEVICE_NOT_READY)?;
    Ok((record, dependency, target_lane, lease))
}

impl HostedIrqRootSession {
    fn lane(&self, lane_index: usize) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
        self.lanes
            .get(lane_index)
            .map(|state| state.lane)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)
    }

    fn has_dpc_dispatch_grant(
        &self,
        lane: HostedIrqLaneView,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
    ) -> bool {
        self.dpc_grant.is_some_and(|(identity, active_grant)| {
            identity == lane.identity && active_grant == grant
        })
    }

    fn push_call_frame(
        &mut self,
        source_lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target_lane_index: usize,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<nt_hosted_runtime::HostedIrqCallFrame, nt_status::NtStatus> {
        let source = self.lane(source_lane_index)?;
        let target = self.lane(target_lane_index)?;
        if self.lanes[source_lane_index].parked_services.last() != Some(&service) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let frame = nt_hosted_runtime::HostedIrqCallFrame {
            source: source.identity,
            service,
            target: target.identity,
            dispatch,
        };
        nt_hosted_runtime::validate_hosted_irq_call_push(&self.call_frames, frame)
            .map_err(|_| nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
        if let Some(parent) = self
            .call_frames
            .iter()
            .rev()
            .find(|candidate| candidate.source == target.identity)
        {
            if self.lanes[target_lane_index].parked_services.last() != Some(&parent.service) {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
        } else if dispatch.depth != 0 {
            return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
        }
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        self.call_frames.push(frame);
        Ok(frame)
    }

    fn pop_call_frame(
        &mut self,
        frame: nt_hosted_runtime::HostedIrqCallFrame,
    ) -> Result<(), nt_status::NtStatus> {
        nt_hosted_runtime::validate_hosted_irq_call_pop(&self.call_frames, frame)
            .map_err(|_| nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
        self.call_frames.pop();
        Ok(())
    }

    fn active_lane_index(
        &self,
        identity: nt_hosted_runtime::HostedIrqLaneIdentity,
    ) -> Option<usize> {
        self.lanes
            .iter()
            .position(|candidate| candidate.lane.identity == identity)
    }

    unsafe fn prepare_target_lane(
        &mut self,
        target: HostedIrqLaneView,
        class: nt_hosted_runtime::HostedIrqTransactionClass,
    ) -> Result<HostedIrqPreparedTarget, nt_status::NtStatus> {
        if let Some(lane_index) = self.active_lane_index(target.identity) {
            if self.lanes[lane_index].transaction.class != class {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
            let parent = self
                .call_frames
                .iter()
                .rev()
                .find(|candidate| candidate.source == target.identity)
                .ok_or(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK))?;
            if self.lanes[lane_index].parked_services.last() != Some(&parent.service) {
                return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
            }
            let depth = parent
                .service
                .depth
                .checked_add(1)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
            if depth as usize >= nt_hosted_runtime::HOSTED_IRQ_ARENA_DEPTH {
                return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
            }
            return Ok(HostedIrqPreparedTarget {
                lane_index,
                depth,
                owns_transaction: false,
            });
        }

        self.lanes
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let transaction = target
            .arena()
            .control
            .root_begin_transaction(target.identity, class)
            .map_err(arena_status)?;
        let lane_index = self.lanes.len();
        self.lanes.push(HostedIrqActiveLane {
            lane: target,
            transaction,
            owns_transaction: true,
            parked_services: Vec::new(),
        });
        Ok(HostedIrqPreparedTarget {
            lane_index,
            depth: 0,
            owns_transaction: true,
        })
    }

    unsafe fn target_marshal_window(
        &self,
        source: HostedIrqLaneView,
        target: HostedIrqPreparedTarget,
        source_depth: u8,
    ) -> Result<HostedProviderMarshalWindowSource, nt_status::NtStatus> {
        let lane = self.lane(target.lane_index)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let offset =
            nt_hosted_runtime::HostedIrqArenaLayout::dispatch_marshal_offset(target.depth as usize)
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let exec_base = lane.arena().dispatch[target.depth as usize]
            .root_idle_marshal_ptr(&lane.arena().control, lane.identity, transaction)
            .map_err(arena_status)? as u64;
        if lane.arena_va.checked_add(offset) != Some(exec_base) {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let component_base = FSD_WORKER_VADDR
            .checked_add(FSD_IRQ_LANE_ARENA_OFFSET)
            .and_then(|base| base.checked_add(offset))
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let target_window = HostedProviderMarshalWindow::new(
            component_base,
            exec_base,
            nt_hosted_runtime::HOSTED_IRQ_ARENA_MARSHAL_BYTES as u64,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_stack_exec_base = source
            .arena_va
            .checked_sub(FSD_IRQ_LANE_ARENA_OFFSET)
            .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_stack_window = HostedProviderMarshalWindow::new(
            FSD_WORKER_VADDR,
            source_stack_exec_base,
            FSD_WORKER_STACK_FRAMES * 0x1000,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_marshal_offset =
            nt_hosted_runtime::HostedIrqArenaLayout::dispatch_marshal_offset(source_depth as usize)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        let source_marshal_window = HostedProviderMarshalWindow::new(
            FSD_WORKER_VADDR
                .checked_add(FSD_IRQ_LANE_ARENA_OFFSET)
                .and_then(|base| base.checked_add(source_marshal_offset))
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?,
            source
                .arena_va
                .checked_add(source_marshal_offset)
                .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?,
            nt_hosted_runtime::HOSTED_IRQ_ARENA_MARSHAL_BYTES as u64,
        )
        .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;
        Ok(HostedProviderMarshalWindowSource::exact(
            target_window,
            source_marshal_window,
            source_stack_window,
        ))
    }

    unsafe fn finish_target_lane(
        &mut self,
        target: HostedIrqPreparedTarget,
    ) -> Result<(), nt_status::NtStatus> {
        if !target.owns_transaction {
            return Ok(());
        }
        if target.lane_index + 1 != self.lanes.len()
            || !self.lanes[target.lane_index].parked_services.is_empty()
            || self.call_frames.iter().any(|frame| {
                frame.source == self.lanes[target.lane_index].lane.identity
                    || frame.target == self.lanes[target.lane_index].lane.identity
            })
        {
            return Err(nt_status::NtStatus(STATUS_POSSIBLE_DEADLOCK));
        }
        let lane = &self.lanes[target.lane_index];
        lane.lane
            .arena()
            .control
            .root_finish_transaction(lane.lane.identity, lane.transaction)
            .map_err(arena_status)?;
        self.lanes.pop();
        Ok(())
    }

    unsafe fn drive_provider_dispatch(
        &mut self,
        source_lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target: HostedIrqPreparedTarget,
        work_id: u64,
        routine: u64,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
        arguments: [u64; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    ) -> Result<u64, nt_status::NtStatus> {
        let source_lane = self.lane(source_lane_index)?;
        let target_lane = self.lane(target.lane_index)?;
        let entry_irql = source_lane
            .arena()
            .control
            .current_irql(source_lane.identity)
            .map_err(arena_status)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let command = nt_hosted_runtime::HostedIrqDispatchCommand {
            kind: nt_hosted_runtime::HostedIrqDispatchKind::ProviderCallback,
            work_id,
            routine,
            object: 0,
            context: 0,
            entry_irql,
            synchronize_irql: entry_irql,
            grant,
            argument_count: nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP as u8,
            arguments,
        };
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let dispatch = target_lane.arena().dispatch[target.depth as usize]
            .root_publish(
                &target_lane.arena().control,
                target_lane.identity,
                transaction,
                target.depth,
                command,
            )
            .map_err(arena_status)?;
        let frame =
            match self.push_call_frame(source_lane_index, service, target.lane_index, dispatch) {
            Ok(frame) => frame,
            Err(status) => {
                self.record_fault(
                    target.lane_index,
                    dispatch,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x4341_4c4c,
                    0,
                    routine,
                    service.transport_words(),
                );
                return Err(status);
            }
        };
        let result = self.drive_dispatch(target.lane_index, dispatch);
        let pop = self.pop_call_frame(frame);
        let result = result?;
        pop?;
        if result.faulted {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::UNSUCCESSFUL
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        if result.status != STATUS_SUCCESS || result.value_count != 1 {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::INVALID_DEVICE_REQUEST
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        Ok(result.values[0])
    }

    unsafe fn provider_import_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let source_lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let dpc_dispatch_grant = self.has_dpc_dispatch_grant(source_lane, command.grant);
        let (dependency, target_lane, _authority_lease) =
            match provider_import_authority(source_lane, command, dpc_dispatch_grant) {
                Ok(authority) => authority,
                Err(status) => return fatal_service_result(status.raw()),
            };
        let target = match self.prepare_target_lane(target_lane, self.lanes[lane_index].transaction.class) {
            Ok(target) => target,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let marshal_window_source =
            match self.target_marshal_window(source_lane, target, service.depth) {
            Ok(window) => window,
            Err(status) => {
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let mut dispatch_error = None;
        let value = service_hosted_provider_export_returning(
            &source_lane.channel,
            command.service_id,
            command.authority_cookie,
            0,
            command.arguments,
            marshal_window_source,
            |singleton, _provider_inst, _exec_code_va, arguments, _caller_rsp, reentrant| {
                if reentrant.is_some() {
                    dispatch_error = Some(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                    return Err(STATUS_INVALID_DEVICE_REQUEST);
                }
                if singleton.instance != dependency.provider_instance
                    || singleton.owner_domain != dependency.provider_domain
                    || command.service_id >= singleton.image_len as u64
                {
                    dispatch_error = Some(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                    return Err(STATUS_INVALID_DEVICE_REQUEST);
                }
                let Some(routine) = singleton.run_va.checked_add(command.service_id) else {
                    dispatch_error = Some(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                    return Err(STATUS_INVALID_DEVICE_REQUEST);
                };
                match self.drive_provider_dispatch(
                    lane_index,
                    service,
                    target,
                    command.service_id,
                    routine,
                    dependency.provider_grant,
                    *arguments,
                ) {
                    Ok(value) => Ok(value),
                    Err(status) => {
                        dispatch_error = Some(status);
                        Err(status.raw())
                    }
                }
            },
        );
        let finish = self.finish_target_lane(target);
        if let Some(status) = dispatch_error {
            return fatal_service_result(status.raw());
        }
        if let Err(status) = finish {
            return fatal_service_result(status.raw());
        }
        service_result(STATUS_SUCCESS, Some(value))
    }

    unsafe fn provider_callback_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let source_lane = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let dpc_dispatch_grant = self.has_dpc_dispatch_grant(source_lane, command.grant);
        let (authority_record, dependency, target_lane, _authority_lease) =
            match provider_callback_authority(source_lane, command, dpc_dispatch_grant) {
                Ok(authority) => authority,
                Err(status) => return fatal_service_result(status.raw()),
            };
        let target = match self.prepare_target_lane(target_lane, self.lanes[lane_index].transaction.class) {
            Ok(target) => target,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let marshal_window_source =
            match self.target_marshal_window(source_lane, target, service.depth) {
            Ok(window) => window,
            Err(status) => {
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let mut dispatch_error = None;
        let mut dispatch = |record: HostedProviderCallbackRecord,
                            _dependent_inst: DriverInstance,
                            _exec_code_va: u64,
                            args: [u64; 4],
                            stack_args: [u64; PROVIDER_CALLBACK_STACK_QWORDS]| {
            if record.callback_cookie != authority_record.callback_cookie
                || record.provider_instance != dependency.provider_instance
                || record.dependent_instance != dependency.dependent_instance
                || record.target != authority_record.target
            {
                dispatch_error = Some(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                return Err(HostedComponentDispatchError::Status(
                    STATUS_INVALID_DEVICE_REQUEST,
                ));
            }
            let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
            arguments[..4].copy_from_slice(&args);
            arguments[4..].copy_from_slice(&stack_args);
            match self.drive_provider_dispatch(
                lane_index,
                service,
                target,
                record.callback_cookie,
                record.target,
                dependency.dependent_grant,
                arguments,
            ) {
                Ok(value) => Ok(value),
                Err(status) => {
                    dispatch_error = Some(status);
                    Err(HostedComponentDispatchError::Status(status.raw()))
                }
            }
        };
        let value = service_hosted_provider_callback_with_dispatch(
            &source_lane.channel,
            command.service_id,
            command.arguments,
            marshal_window_source,
            &mut dispatch,
        );
        let finish = self.finish_target_lane(target);
        if let Some(status) = dispatch_error {
            return fatal_service_result(status.raw());
        }
        if let Err(status) = finish {
            return fatal_service_result(status.raw());
        }
        service_result(STATUS_SUCCESS, Some(value))
    }

    unsafe fn class_callback_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        use nt_io_manager::class_service_callback::{ClassServiceBinding, ClassServiceThunk};

        let source = match self.lane(lane_index) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        if self.lanes[lane_index].transaction.class
            != nt_hosted_runtime::HostedIrqTransactionClass::Dpc
            || !self.has_dpc_dispatch_grant(source, command.grant)
            || command.argument_count != 4
            || command.authority_cookie != command.target_domain_cookie
            || command.arguments[1] >= command.arguments[2]
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let class_domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(command.target_domain_id),
            cookie: command.target_domain_cookie,
        };
        let (port_index, class_index, port_alias, class_main, routine, control) =
            match hosted_class_callback_thunk::admit_irq_request(
                command.service_id,
                class_domain,
                command.arguments[0],
            ) {
                Ok(binding) => binding,
                Err(status) => return fatal_service_result(status.raw()),
            };
        let port_domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(source.identity.domain_id),
            cookie: source.identity.domain_cookie,
        };
        if port_index != source.projection_instance
            || port_alias.domain() != port_domain
            || class_main.domain() != class_domain
            || instance(class_index).and_then(instance_domain_identity) != Some(class_domain)
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let Some(target_lane) = hosted_irq_lanes().and_then(|lanes| {
            lanes.iter().find(|row| {
                row.projection_instance == class_index
                    && row.domain == class_domain
                    && row.state == HostedIrqLaneState::Ready
            })
        }) else {
            return fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw());
        };
        let target_lane = match lane_view_for_domain(
            class_index,
            class_domain,
            target_lane.identity.lane_generation,
        ) {
            Ok(lane) => lane,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let target = match self.prepare_target_lane(
            target_lane,
            nt_hosted_runtime::HostedIrqTransactionClass::Callback,
        ) {
            Ok(target) => target,
            Err(status) => return fatal_service_result(status.raw()),
        };
        if self.class_acks.try_reserve(1).is_err() {
            let _ = self.finish_target_lane(target);
            return fatal_service_result(STATUS_INSUFFICIENT_RESOURCES);
        }
        let Some(port_instance) = instance(port_index) else {
            let _ = self.finish_target_lane(target);
            return fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw());
        };
        let length = command.arguments[2] - command.arguments[1];
        let mut input = match hosted_device_allocations::pin_temporary_pool_range(
            port_instance,
            command.arguments[1],
            length,
        ) {
            Ok(pin) => pin,
            Err(status) => {
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let (output, output_range) = match hosted_irq_stack_lease::capture(
            port_index,
            source.identity,
            service,
            command,
            command.arguments[3],
        ) {
            Ok(lease) => lease,
            Err(status) => {
                let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let binding = ClassServiceBinding {
            class: class_main,
            port: port_alias,
            control,
            thunk: ClassServiceThunk {
                domain: class_domain,
                address: routine,
                generation: class_domain.cookie,
            },
        };
        let callback = hosted_class_callback_lane::ClassCallbackRecord {
            port_domain,
            class_domain,
            port_device: port_alias,
            class_device: class_main,
            thunk: binding.thunk,
            input_pin: hosted_class_callback_lane::PortInputPin {
                domain: port_domain,
                allocation: input.allocation(),
            },
            input_start: command.arguments[1],
            input_end: command.arguments[2],
            output_pin: hosted_class_callback_lane::ConsumedOutputPin::IrqStack(output_range),
            output_address: command.arguments[3],
            control,
        };
        let bytes = match callback.validate(binding) {
            Ok(bytes) => bytes,
            Err(_) => {
                let _ = hosted_irq_stack_lease::abort_unentered(
                    output, source.identity, service, command.grant,
                );
                let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
                let _ = self.finish_target_lane(target);
                return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
            }
        };
        let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) else {
            let _ = hosted_irq_stack_lease::abort_unentered(
                output, source.identity, service, command.grant,
            );
            let _ = hosted_device_allocations::release_temporary_pool_pin(&mut input);
            let _ = self.finish_target_lane(target);
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (start, end) = match buffer.stage_pinned_port_range(
            &input, command.arguments[1], bytes,
        ) {
            Ok(range) => range,
            Err(status) => {
                buffer.retain_uncertain();
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let consumed_pointer = match buffer.zero_consumed() {
            Ok(pointer) => pointer,
            Err(status) => {
                buffer.retain_uncertain();
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                let _ = self.finish_target_lane(target);
                return fatal_service_result(status.raw());
            }
        };
        let Some(target_grant) = nt_hosted_runtime::HostedIrqGrantIdentity::for_lane(
            target_lane.identity, class_main.generation(),
        ) else {
            buffer.retain_uncertain();
            let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
            let _ = hosted_irq_stack_lease::retain_indeterminate(output);
            let _ = self.finish_target_lane(target);
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
        arguments[..4].copy_from_slice(&[class_main.address(), start, end, consumed_pointer]);
        let dispatch = self.dispatch_class_callback(
            lane_index, service, target, command.service_id, routine, target_grant, arguments,
        );
        let finish = self.finish_target_lane(target);
        let consumed = match (dispatch, finish) {
            (Ok(()), Ok(())) => match hosted_class_callback_thunk::buffer(command.service_id)
                .ok_or(nt_status::NtStatus::INVALID_HANDLE)
                .and_then(|buffer| buffer.read_consumed())
            {
                Ok(count) if count <= (bytes / match control {
                    nt_io_manager::retained_connect_forward::ConnectControl::Keyboard => 12,
                    nt_io_manager::retained_connect_forward::ConnectControl::Mouse => 24,
                }) as u32 => count,
                Ok(_) => {
                    if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                        buffer.retain_uncertain();
                    }
                    let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                    let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                    hosted_class_callback_thunk::block(command.service_id);
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                }
                Err(status) => {
                    if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                        buffer.retain_uncertain();
                    }
                    let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                    let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                    hosted_class_callback_thunk::block(command.service_id);
                    return fatal_service_result(status.raw());
                }
            },
            (Err(status), _) | (_, Err(status)) => {
                if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                    buffer.retain_uncertain();
                }
                let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
                let _ = hosted_irq_stack_lease::retain_indeterminate(output);
                hosted_class_callback_thunk::block(command.service_id);
                return fatal_service_result(status.raw());
            }
        };
        if let Err(status) = hosted_irq_stack_lease::write_consumed(
            output, source.identity, service, command.grant, consumed,
        ) {
            if let Some(buffer) = hosted_class_callback_thunk::buffer(command.service_id) {
                buffer.retain_uncertain();
            }
            let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&input);
            let _ = hosted_irq_stack_lease::retain_indeterminate(output);
            hosted_class_callback_thunk::block(command.service_id);
            return fatal_service_result(status.raw());
        }
        if control == nt_io_manager::retained_connect_forward::ConnectControl::Keyboard {
            trace_keyboard_class_records(&input, command.arguments[1], bytes, consumed);
        }
        self.class_acks.push(ClassCallbackAck {
            cookie: command.service_id,
            lane: source.identity,
            token: service,
            grant: command.grant,
            input,
            output,
        });
        service_result(STATUS_SUCCESS, None)
    }

    unsafe fn dispatch_class_callback(
        &mut self,
        source_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        target: HostedIrqPreparedTarget,
        cookie: u64,
        routine: u64,
        grant: nt_hosted_runtime::HostedIrqGrantIdentity,
        arguments: [u64; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    ) -> Result<(), nt_status::NtStatus> {
        let lane = self.lane(target.lane_index)?;
        self.call_frames
            .try_reserve(1)
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        let transaction = self.lanes[target.lane_index].transaction;
        let dispatch = lane.arena().dispatch[target.depth as usize]
            .root_publish(
                &lane.arena().control,
                lane.identity,
                transaction,
                target.depth,
                nt_hosted_runtime::HostedIrqDispatchCommand {
                    kind: nt_hosted_runtime::HostedIrqDispatchKind::ClassServiceCallback,
                    work_id: cookie,
                    routine,
                    object: 0,
                    context: 0,
                    entry_irql: DISPATCH_LEVEL,
                    synchronize_irql: DISPATCH_LEVEL,
                    grant,
                    argument_count: 4,
                    arguments,
                },
            )
            .map_err(arena_status)?;
        let frame = self.push_call_frame(source_index, service, target.lane_index, dispatch)?;
        let result = self.drive_dispatch(target.lane_index, dispatch);
        let pop = self.pop_call_frame(frame);
        let result = result?;
        pop?;
        if result.faulted || result.status != STATUS_SUCCESS || result.value_count != 0 {
            return Err(if result.status == STATUS_SUCCESS {
                nt_status::NtStatus::INVALID_DEVICE_REQUEST
            } else {
                nt_status::NtStatus(result.status)
            });
        }
        Ok(())
    }

    fn quarantine_class_ack(&mut self, index: usize) {
        let receipt = self.class_acks.swap_remove(index);
        if let Some(buffer) = hosted_class_callback_thunk::buffer(receipt.cookie) {
            buffer.retain_uncertain();
        }
        let _ = hosted_device_allocations::retain_temporary_pool_pin_uncertain(&receipt.input);
        let _ = hosted_irq_stack_lease::retain_indeterminate(receipt.output);
        hosted_class_callback_thunk::block(receipt.cookie);
    }

    fn quarantine_unacknowledged_class_callbacks(&mut self) -> bool {
        let leaked = !self.class_acks.is_empty();
        while !self.class_acks.is_empty() {
            self.quarantine_class_ack(self.class_acks.len() - 1);
        }
        leaked
    }

    unsafe fn retire_class_ack(
        &mut self,
        index: usize,
        source: HostedIrqLaneView,
    ) -> Result<(), nt_status::NtStatus> {
        use nt_io_manager::CompletionAcknowledgement;

        let receipt = &self.class_acks[index];
        let acknowledged = source.arena().service[receipt.token.depth as usize]
            .root_acknowledged(source.identity, receipt.token)
            .map_err(arena_status)?;
        if !acknowledged || receipt.lane != source.identity {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let receipt = &self.class_acks[index];
        if !hosted_irq_stack_lease::release_after_ack(
            receipt.output,
            receipt.lane,
            receipt.token,
            receipt.grant,
            CompletionAcknowledgement::Acknowledged,
        ) {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        let cookie = self.class_acks[index].cookie;
        if hosted_class_callback_thunk::buffer(cookie)
            .is_none_or(|buffer| buffer.acknowledge_callback().is_err()) {
            self.quarantine_class_ack(index);
            return Err(nt_status::NtStatus::INVALID_HANDLE);
        }
        if let Err(status) = hosted_device_allocations::release_temporary_pool_pin(
            &mut self.class_acks[index].input,
        ) {
            self.quarantine_class_ack(index);
            return Err(status);
        }
        self.class_acks.swap_remove(index);
        Ok(())
    }

    unsafe fn record_fault(
        &self,
        lane_index: usize,
        token: nt_hosted_runtime::HostedIrqArenaToken,
        kind: nt_hosted_runtime::HostedIrqFaultKind,
        code: u64,
        instruction_pointer: u64,
        address: u64,
        parameters: [u64; 4],
    ) {
        let Ok(lane) = self.lane(lane_index) else {
            return;
        };
        let _ = lane.arena().control.record_first_fault(
            lane.identity,
            nt_hosted_runtime::HostedIrqFaultRecord {
                kind,
                transaction: token.transaction,
                sequence: token.sequence,
                depth: token.depth,
                direction: token.direction,
                code,
                instruction_pointer,
                address,
                parameters,
            },
        );
        if let Some(lane) = hosted_irq_lanes_mut()
            .iter_mut()
            .find(|candidate| candidate.identity == lane.identity)
        {
            lane.state = HostedIrqLaneState::Quarantined;
        }
    }

    unsafe fn exchange(
        &mut self,
        lane_index: usize,
        reply: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<crate::spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus> {
        let retained = self.lane(lane_index)?;
        let lane = lane_view_for_domain(
            retained.projection_instance,
            HostedDomainIdentity {
                domain_id: nt_io_manager::HostedDomainId(retained.identity.domain_id),
                cookie: retained.identity.domain_cookie,
            },
            retained.identity.lane_generation,
        )?;
        if lane.identity != retained.identity
            || lane.channel.ingress_route != retained.channel.ingress_route
            || lane.channel.tcb != retained.channel.tcb
            || lane.channel.pml4 != retained.channel.pml4
            || lane.channel.reply_cap != retained.channel.reply_cap
            || lane.arena_va != retained.arena_va
            || lane.badge != retained.badge
        {
            return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
        // A refused park sent nothing to the lane; the caller keeps the line for a redrive.
        let Ok(result) = crate::spawn_hosts::component_hosted_irq_exchange(
            &lane.channel,
            crate::spawn_hosts::HostedIrqExchangeAction::ReplyToken {
                identity: lane.identity,
                token: reply,
            },
            lane.badge,
            FSD_IRQ_LANE_COMPLETION_LABEL,
        ) else {
            print_str(b"[hosted-irq-exchange] parent-park-refused\n");
            return Err(nt_status::NtStatus::DEVICE_BUSY);
        };
        if result.parent == crate::spawn_hosts::IrqExchangeParent::RootQueued {
            print_str(b"[hosted-irq-exchange] parent-restore-refused root-queued\n");
        }
        let current_lane = lane_view_for_domain(
            lane.projection_instance,
            HostedDomainIdentity {
                domain_id: nt_io_manager::HostedDomainId(lane.identity.domain_id),
                cookie: lane.identity.domain_cookie,
            },
            lane.identity.lane_generation,
        );
        let advanced_reply = match current_lane.as_ref() {
            Ok(current)
                if current.channel.ingress_route == lane.channel.ingress_route
                    && current.channel.tcb == lane.channel.tcb
                    && current.channel.pml4 == lane.channel.pml4
                    && current.arena_va == lane.arena_va
                    && current.badge == lane.badge =>
            {
                nt_hosted_runtime::advance_authenticated_irq_session_reply(
                    retained.identity,
                    current.identity,
                    retained.channel.reply_cap,
                    result.reply_cap,
                    Some(current.channel.reply_cap),
                )
            }
            _ => None,
        };
        if advanced_reply.is_none()
            || result.message == crate::spawn_hosts::HostedIrqExchangeMessage::Wall
        {
            print_str(b"[hosted-irq-arena-fault] domain=");
            print_u64(lane.identity.domain_id);
            print_str(b" cookie=");
            print_u64(lane.identity.domain_cookie);
            print_str(b" lane-generation=");
            print_u64(lane.identity.lane_generation);
            print_str(b" wall-label=");
            print_u64(result.wall_label);
            match lane.arena().control.first_fault(lane.identity) {
                Ok(Some(fault)) => {
                    print_str(b" kind=");
                    print_u64(fault.kind as u32 as u64);
                    print_str(b" code=");
                    print_u64(fault.code);
                    print_str(b" transaction=");
                    print_u64(fault.transaction);
                    print_str(b" sequence=");
                    print_u64(fault.sequence);
                    print_str(b" depth=");
                    print_u64(fault.depth as u64);
                    print_str(b" direction=");
                    print_u64(fault.direction as u32 as u64);
                    print_str(b" ip=0x");
                    print_hex64(fault.instruction_pointer);
                    print_str(b" address=0x");
                    print_hex64(fault.address);
                    print_str(b" parameters=0x");
                    for (index, parameter) in fault.parameters.into_iter().enumerate() {
                        if index != 0 {
                            print_str(b",");
                        }
                        print_hex64(parameter);
                    }
                }
                Ok(None) => print_str(b" first-fault=none"),
                Err(error) => {
                    print_str(b" first-fault-read-error=");
                    print_u64(error as u32 as u64);
                }
            }
            print_str(b"\n");
            self.record_fault(
                lane_index,
                reply,
                nt_hosted_runtime::HostedIrqFaultKind::Transport,
                result.wall_label,
                result.wall_ip,
                result.wall_addr,
                [
                    result.wall_flags,
                    result.wall_exception,
                    result.wall_code,
                    result.faults.saturating_add(result.demand),
                ],
            );
            return Err(nt_status::NtStatus::UNSUCCESSFUL);
        }
        let Some(advanced_reply) = advanced_reply else {
            return Err(nt_status::NtStatus::UNSUCCESSFUL);
        };
        self.lanes[lane_index].lane.channel.reply_cap = advanced_reply;
        Ok(result.message)
    }

    unsafe fn actual_lock_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let connection = match connection_for_service(lane, command) {
            Ok(connection) => connection,
            Err(status) => return fatal_service_result(status.raw()),
        };
        if command.service_id != connection.actual_lock.lock_token {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::AcquireActualLock => {
                if self
                    .outer_lock
                    .is_some_and(|lease| lease.identity == connection.actual_lock)
                    || self
                        .service_locks
                        .iter()
                        .any(|lease| lease.identity == connection.actual_lock)
                {
                    return fatal_service_result(STATUS_POSSIBLE_DEADLOCK);
                }
                match hosted_irq_actual_locks_mut()
                    .acquire(connection.actual_lock, connection.rundown.identity())
                {
                    Ok(lease) => {
                        if self.service_locks.try_reserve(1).is_err() {
                            let _ = release_hosted_irq_actual_lock_lease(lease);
                            return fatal_service_result(STATUS_INSUFFICIENT_RESOURCES);
                        }
                        self.service_locks.push(lease);
                        service_result(STATUS_SUCCESS, Some(lease.sequence))
                    }
                    Err(InterruptActualLockError::Busy) => {
                        fatal_service_result(STATUS_POSSIBLE_DEADLOCK)
                    }
                    Err(error) => fatal_service_result(hosted_irq_actual_lock_status(error).raw()),
                }
            }
            nt_hosted_runtime::HostedIrqServiceKind::ReleaseActualLock => {
                let sequence = command.arguments[0];
                let Some(lease) = self.service_locks.last().copied().filter(|lease| {
                    lease.identity == connection.actual_lock
                        && lease.owner == connection.rundown.identity()
                        && lease.sequence == sequence
                }) else {
                    return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
                };
                match release_hosted_irq_actual_lock_lease(lease) {
                    Ok(()) => {
                        self.service_locks.pop();
                        service_result(STATUS_SUCCESS, None)
                    }
                    Err(status) => fatal_service_result(status.raw()),
                }
            }
            _ => fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
        }
    }

    unsafe fn queue_dpc_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
            || command.arguments[0] == 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let resource = if root_dpc_grant {
            self.dpc_resource
        } else if lane_has_connection_grant(lane, command.grant) {
            let connection = match connection_for_service(lane, command) {
                Ok(connection) => connection,
                Err(status) => return fatal_service_result(status.raw()),
            };
            match hosted_dpc_resource_for_binding(connection.binding) {
                Some(resource) => Some(resource),
                None => return fatal_service_result(nt_status::NtStatus::DEVICE_NOT_CONNECTED.raw()),
            }
        } else {
            // A provider dependency grant carries no local device registration.
            None
        };
        let instance_index = lane.projection_instance;
        let queue = match queue_hosted_driver_dpc(
            instance_index,
            command.service_id,
            Some(command.arguments[0]),
            Some(command.arguments[1]),
            command.arguments[2],
            command.arguments[3],
            resource,
        ) {
            Ok(queue) => queue,
            Err(status) => return fatal_service_result(status.raw()),
        };
        let (inserted, identity) = match queue {
            HostedDpcQueueResult::Queued(identity) => (true, identity),
            HostedDpcQueueResult::AlreadyQueued(identity) => (false, identity),
        };
        super::hosted_dpc_transition_trace::record(
            0, Some(identity.owner), command.service_id, identity.generation,
            u64::from(inserted), STATUS_SUCCESS, 0, 0,
        );
        let mut result = service_result(STATUS_SUCCESS, Some(inserted as u64));
        result.value_count = 2;
        result.values[1] = identity.generation;
        result
    }

    unsafe fn remove_dpc_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let Some(owner) = HostedDpcOwner::new(
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            lane.identity.lane_generation,
        ) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        match remove_hosted_driver_dpc(lane.projection_instance, Some(owner), command.service_id) {
            Ok(removed) => service_result(STATUS_SUCCESS, Some(removed as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn mdl_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_MDL_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
            || command.arguments[0] == 0
            || command.arguments[1] == 0
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let status = service_hosted_irq_lane_mdl(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        );
        service_result(status, None)
    }

    unsafe fn dma_free_mapping_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_free_mapping(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok(()) => service_result(STATUS_SUCCESS, None),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn dma_query_sg_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_query_sg(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok((map, context)) => {
                let mut result = service_result(STATUS_SUCCESS, Some(map));
                result.value_count = 2;
                result.values[1] = context;
                result
            }
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn dma_put_sg_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_DMA_ADAPTER_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 4
            || command.arguments[..4].iter().any(|argument| *argument == 0)
            || command.arguments[4..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_dma_put_sg(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        ) {
            Ok(()) => service_result(STATUS_SUCCESS, None),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn set_event_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_KE_SET_EVENT_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 1
            || command.arguments[0] == 0
            || command.arguments[1..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        match service_hosted_irq_lane_set_event(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
        ) {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u32 as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    /// The driver instance whose own IRQ lane requested a root service: the lane's domain and
    /// grant are the authority, never a component-supplied identity.
    unsafe fn lane_driver(
        &self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
        service_id: u64,
    ) -> Result<(usize, DriverInstance), nt_hosted_runtime::HostedIrqArenaResult> {
        let refused = fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        let lane = self.lane(lane_index).map_err(|_| refused)?;
        if command.service_id != service_id
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return Err(refused);
        }
        let inst = instance(lane.projection_instance).ok_or(refused)?;
        let domain = instance_domain_identity(inst).ok_or(refused)?;
        if domain.domain_id.raw() != lane.identity.domain_id
            || domain.cookie != lane.identity.domain_cookie
        {
            return Err(refused);
        }
        Ok((lane.projection_instance, inst))
    }

    /// `HalMakeBeep` from the lane's DPC.
    unsafe fn hal_beep_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        if let Err(refused) = self.lane_driver(lane_index, command, FSD_SERVICE_HAL_BEEP_LABEL) {
            return refused;
        }
        let Ok(frequency) = u32::try_from(command.arguments[0]) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, beeping) = hosted_driver_hal_beep::program(frequency);
        service_result(status, Some(beeping))
    }

    /// `IoStartNextPacket` from the lane's DPC: the root dequeues, StartIo runs on the lane.
    unsafe fn start_next_packet_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_DEVICE_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [device, cancelable, ..] = command.arguments;
        let (status, start_io, serial, irp) =
            hosted_start_io::start_next_packet_for(index, inst, device, cancelable != 0);
        values_result(status, &[start_io, serial, irp])
    }

    /// PsGetCurrentThreadId and the other current-identity queries from the lane's DPC or ISR.
    /// The lane runs on HOSTED_IRQ_LANE_PROCESSOR, so its current thread is that processor's
    /// idle thread in PsIdleProcess, as for an NT DPC that interrupted no other thread.
    unsafe fn current_identity_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (_, inst) = match self.lane_driver(
            lane_index, command, FSD_SERVICE_PS_GET_CURRENT_THREAD_ID_LABEL,
        ) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        match driver_ps_context::project_idle(inst, u32::from(HOSTED_IRQ_LANE_PROCESSOR)) {
            Ok((pid, tid, process, thread, teb)) => {
                let value = match command.arguments[0] {
                    1 => tid,
                    2 => pid,
                    3 => thread,
                    4 => process,
                    5 => teb,
                    // PsIdleProcess is the native kernel process, never a Wow64 process.
                    6 => 0,
                    _ => return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
                };
                service_result(STATUS_SUCCESS, Some(value))
            }
            Err(status) => service_result(status as i32, Some(0)),
        }
    }

    /// HalGet/SetBusDataByOffset from the lane's DPC, on instance-owned storage.
    unsafe fn pci_config_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_PCI_CONFIG_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [bus_slot, buffer, range, op, ..] = command.arguments;
        let (status, transferred) = pci_config_for(index, inst, None, bus_slot, buffer, range, op);
        service_result(status, Some(transferred))
    }

    /// IofCallDriver from the lane's DPC to a cross-domain DEVICE_OBJECT. The reply is the
    /// primary forward's op 1 `(status, disposition, token)`. Admission is exact; the target
    /// dispatch on its own lane is not yet served, so an admitted call is refused, untouched,
    /// with STATUS_INVALID_DEVICE_REQUEST, as for a target with no handler for its major.
    unsafe fn call_driver_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        use nt_io_manager::hosted_forward_progress::HostedForwardDispatchReply;
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let Some(source) = hosted_forward_projection::ForwardSource::new(index, inst) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let [device, irp, ..] = command.arguments;
        let status = match hosted_source_irp_ledger::admit_call_driver(source, irp, device) {
            Ok(_) => STATUS_INVALID_DEVICE_REQUEST,
            Err(refusal) => refusal.status().raw(),
        };
        let (status, disposition) = HostedForwardDispatchReply::Rejected(status)
            .words()
            .expect("a refusal is never STATUS_PENDING");
        values_result(status, &[disposition, 0])
    }

    /// IoAllocateIrp from the lane's DPC: register its pool packet in the source IRP ledger.
    unsafe fn allocate_irp_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_SOURCE_IRP_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [irp, bytes, stack_count, ..] = command.arguments;
        let (status, ticket, generation) =
            hosted_source_irp_ledger::register_for(index, inst, irp, bytes, stack_count);
        values_result(status, &[ticket, generation])
    }

    /// ObfDereferenceObject from the lane's DPC: drop one reference; final deletion is deferred
    /// to a PASSIVE_LEVEL root worker (see `hosted_lane_dereference`).
    unsafe fn deferred_dereference_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let [object, kind, ..] = command.arguments;
        let Some(kind) = nt_hosted_runtime::HostedDereferenceObjectKind::from_raw(kind) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (index, inst) =
            match self.lane_driver(lane_index, command, hosted_lane_dereference::service_id(kind)) {
                Ok(driver) => driver,
                Err(refused) => return refused,
            };
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, count) =
            hosted_lane_dereference::dereference_for(index, inst, lane.identity, service, object, kind);
        values_result(status, &[count])
    }

    /// IoWMIWriteEvent from the lane's DPC.
    unsafe fn wmi_write_event_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (_, inst) = match self.lane_driver(lane_index, command, hosted_driver_wmi::LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        service_result(hosted_wmi_event::write_event_for(inst, command.arguments[0]), None)
    }

    /// KePulseEvent or KeReleaseSemaphore (Wait == FALSE) from the lane's DPC.
    unsafe fn dispatcher_signal_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
        service_id: u64,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, service_id) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let arguments = [command.arguments[0], command.arguments[1]];
        match service_hosted_irq_lane_dispatcher_signal(index, inst, command.kind, arguments) {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u32 as u64)),
            Err(status) => service_result(status, Some(0)),
        }
    }

    unsafe fn start_next_packet_returned_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let (index, inst) = match self.lane_driver(lane_index, command, FSD_SERVICE_DEVICE_LABEL) {
            Ok(driver) => driver,
            Err(refused) => return refused,
        };
        let [serial, irp, device, ..] = command.arguments;
        let (status, ..) =
            hosted_start_io::start_next_packet_returned_for(index, inst, serial, irp, device);
        values_result(status, &[])
    }

    unsafe fn begin_local_irp_completion_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_SOURCE_IRP_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != 1
            || command.arguments[0] == 0
            || command.arguments[1..].iter().any(|argument| *argument != 0)
            || (!self.has_dpc_dispatch_grant(lane, command.grant)
                && !lane_has_service_grant(lane, command.grant))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let (status, limit, _generation) = hosted_source_irp_ledger::begin_irq_local_completion(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.arguments[0],
        );
        if status == STATUS_SUCCESS || status == nt_status::NtStatus::OBJECT_NAME_NOT_FOUND.raw() {
            service_result(status, Some(limit))
        } else {
            fatal_service_result(status)
        }
    }

    unsafe fn timer_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (service_id, argument_count) = match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::TimerCancel =>
                (FSD_SERVICE_KE_CANCEL_TIMER_LABEL, 1),
            nt_hosted_runtime::HostedIrqServiceKind::TimerSet =>
                (FSD_SERVICE_KE_SET_TIMER_LABEL, 4),
            _ => return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST),
        };
        if command.service_id != service_id
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.authority_cookie != 0
            || command.argument_count != argument_count
            || command.arguments[0] == 0
            || (argument_count == 1 && command.arguments[1..].iter().any(|arg| *arg != 0))
            || (argument_count == 4 && (command.arguments[2] > u32::MAX as u64
                || command.arguments[4..].iter().any(|arg| *arg != 0)))
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self.has_dpc_dispatch_grant(lane, command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let previous = service_hosted_irq_lane_timer(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            command.kind,
            command.arguments[0],
            command.arguments[1] as i64,
            command.arguments[2] as u32,
            command.arguments[3],
        );
        match previous {
            Ok(previous) => service_result(STATUS_SUCCESS, Some(previous as u64)),
            Err(status) => fatal_service_result(status.raw()),
        }
    }

    unsafe fn pool_retirement_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let root_dpc_grant = self
            .dpc_grant
            .is_some_and(|(identity, grant)| identity == lane.identity && grant == command.grant);
        if !root_dpc_grant && !lane_has_service_grant(lane, command.grant) {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let Ok(current_irql) = lane.arena().control.current_irql(lane.identity) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let Some((operation, address)) = command.pool_retirement_arguments(
            lane.identity,
            command.grant,
            FSD_SERVICE_SOURCE_IRP_LABEL,
            current_irql,
        ) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let status = service_hosted_irq_lane_pool_retirement(
            lane.projection_instance,
            lane.identity.domain_id,
            lane.identity.domain_cookie,
            operation,
            address,
        );
        service_result(status, None)
    }

    unsafe fn mmio_request_service(
        &mut self,
        lane_index: usize,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        let Ok(lane) = self.lane(lane_index) else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        if command.service_id != FSD_SERVICE_MMIO_REQUEST_LABEL
            || command.target_domain_id != lane.identity.domain_id
            || command.target_domain_cookie != lane.identity.domain_cookie
            || command.argument_count != 4
        {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        }
        let root_dpc_grant = self.dpc_grant.is_some_and(|(identity, grant)| {
            identity == lane.identity && grant == command.grant
        });
        let binding = if root_dpc_grant {
            self.dpc_resource.and_then(|resource| {
                hosted_dpc_binding_for_resource(resource, lane.projection_instance)
            })
        } else if lane_has_connection_grant(lane, command.grant) {
            connection_for_service(lane, command)
                .ok()
                .map(|connection| connection.binding)
        } else {
            // A provider dependency grant has no authority over a particular MMIO device.
            None
        };
        let Some(binding) = binding else {
            return fatal_service_result(STATUS_INVALID_DEVICE_REQUEST);
        };
        let (status, value) = hosted_mmio_broker::request_for_binding(
            binding,
            command.arguments[0],
            command.arguments[1],
            command.arguments[2],
            command.arguments[3],
        );
        service_result(status, (status == STATUS_SUCCESS && command.arguments[0] == 1)
            .then_some(value))
    }

    unsafe fn execute_service(
        &mut self,
        lane_index: usize,
        service: nt_hosted_runtime::HostedIrqArenaToken,
        command: nt_hosted_runtime::HostedIrqServiceCommand,
    ) -> nt_hosted_runtime::HostedIrqArenaResult {
        match command.kind {
            nt_hosted_runtime::HostedIrqServiceKind::AcquireActualLock
            | nt_hosted_runtime::HostedIrqServiceKind::ReleaseActualLock => {
                self.actual_lock_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::QueueDpc => {
                self.queue_dpc_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::RemoveDpc => {
                self.remove_dpc_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::Mdl => self.mdl_service(lane_index, command),
            nt_hosted_runtime::HostedIrqServiceKind::TimerCancel
            | nt_hosted_runtime::HostedIrqServiceKind::TimerSet => {
                self.timer_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PoolRetirement => {
                self.pool_retirement_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ProviderImport => {
                self.provider_import_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ProviderCallbackRequest => {
                self.provider_callback_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaFreeMapping => {
                self.dma_free_mapping_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaQuerySg => {
                self.dma_query_sg_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DmaPutSg => {
                self.dma_put_sg_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::SetEvent => {
                self.set_event_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::HalMakeBeep => {
                self.hal_beep_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::StartNextPacket => {
                self.start_next_packet_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::StartNextPacketReturned => {
                self.start_next_packet_returned_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::AllocateIrp => {
                self.allocate_irp_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::DeferredDereference => {
                self.deferred_dereference_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PciConfig => {
                self.pci_config_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::MmioRequest => {
                self.mmio_request_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::CurrentIdentity => {
                self.current_identity_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::WmiWriteEvent => {
                self.wmi_write_event_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::PulseEvent => {
                self.dispatcher_signal_service(lane_index, command, FSD_SERVICE_KE_PULSE_EVENT_LABEL)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ReleaseSemaphore => self.dispatcher_signal_service(
                lane_index, command, FSD_SERVICE_KE_RELEASE_SEMAPHORE_LABEL,
            ),
            nt_hosted_runtime::HostedIrqServiceKind::BeginLocalIrpCompletion => {
                self.begin_local_irp_completion_service(lane_index, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest => {
                self.class_callback_service(lane_index, service, command)
            }
            nt_hosted_runtime::HostedIrqServiceKind::CallDriver => {
                self.call_driver_service(lane_index, command)
            }
            // No CallDriver issues a dispatch token yet, so an acknowledgement has no exact
            // owner: it is a protocol violation of the lane.
            nt_hosted_runtime::HostedIrqServiceKind::CallDriverAcknowledge => {
                fatal_service_result(STATUS_INVALID_DEVICE_REQUEST)
            }
        }
    }

    unsafe fn service_and_resume(
        &mut self,
        lane_index: usize,
        parent: nt_hosted_runtime::HostedIrqArenaToken,
        service: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<crate::spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus> {
        use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalSourceKind};
        let lane = self.lane(lane_index).map_err(|status| {
            trace_irq_broker_step_failure(b"service-lane", None, parent, Some(service), status,
                [lane_index as u64, 0, 0]);
            status
        })?;
        let transaction = self
            .lanes
            .get(lane_index)
            .map(|state| state.transaction)
            .ok_or_else(|| {
                let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
                trace_irq_broker_step_failure(b"service-transaction", Some(lane), parent,
                    Some(service), status, [lane_index as u64, 0, 0]);
                status
            })?;
        let Some(cursor) = nt_hosted_runtime::HostedIrqServiceCursor::new(
            lane.identity, transaction, parent, service,
        ) else {
            self.record_fault(
                lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                0x5352_5644,
                0,
                0,
                parent.transport_words(),
            );
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            trace_irq_broker_step_failure(b"service-cursor", Some(lane), parent,
                Some(service), status, [0; 3]);
            return Err(status);
        };
        let route = lane.channel.ingress_route.ok_or_else(|| {
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            trace_irq_broker_step_failure(b"service-route-missing", Some(lane), parent,
                Some(service), status, [0; 3]);
            status
        })?;
        let reply = lane.channel.reply_cap;
        let source = runtime::physical_source(route).map_err(|_| {
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            trace_irq_broker_step_failure(b"service-source-lookup", Some(lane), parent,
                Some(service), status, [route.badge(), route.endpoint(), reply]);
            status
        })?;
        if route.badge() != lane.badge || route.endpoint() != lane.channel.fault_ep {
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            trace_irq_broker_step_failure(b"service-route-authority", Some(lane), parent,
                Some(service), status, [route.badge(), route.endpoint(), lane.channel.fault_ep]);
            return Err(status);
        }
        let current_reply = if reply == 0 { None } else { runtime::current_reply(route).ok() };
        if reply == 0 || current_reply != Some(reply) {
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            trace_irq_broker_step_failure(b"service-current-reply", Some(lane), parent,
                Some(service), status, [reply, current_reply.unwrap_or(0), 0]);
            return Err(status);
        }
        if source.kind != PhysicalSourceKind::Interrupt(cursor.lane())
            || source.tcb != lane.channel.tcb || source.pml4 != lane.channel.pml4 {
            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
            // Detail bits 0/1/2 report kind, TCB and PML4 matches, respectively.
            trace_irq_broker_step_failure(b"service-source-admission", Some(lane), parent,
                Some(service), status, [
                    u64::from(source.kind == PhysicalSourceKind::Interrupt(cursor.lane()))
                        | (u64::from(source.tcb == lane.channel.tcb) << 1)
                        | (u64::from(source.pml4 == lane.channel.pml4) << 2),
                    source.tcb, source.pml4,
                ]);
            return Err(status);
        }
        let arena = lane.arena();
        let command = arena.service[service.depth as usize]
            .root_begin(&arena.control, lane.identity, service)
            .map_err(|error| {
                let status = arena_status(error);
                trace_irq_broker_step_failure(b"service-root-begin", Some(lane), parent,
                    Some(service), status, [0; 3]);
                status
            })?;
        self.lanes
            .get_mut(lane_index)
            .ok_or_else(|| {
                let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
                trace_irq_broker_step_failure(b"service-park-owner", Some(lane), parent,
                    Some(service), status, [lane_index as u64, 0, 0]);
                status
            })?
            .parked_services
            .try_reserve(1)
            .map_err(|_| {
                let status = nt_status::NtStatus::INSUFFICIENT_RESOURCES;
                trace_irq_broker_step_failure(b"service-park-reserve", Some(lane), parent,
                    Some(service), status, [0; 3]);
                status
            })?;
        self.lanes[lane_index].parked_services.push(service);
        self.continue_service_step(HostedIrqServiceStep {
            lane_index, cursor, route, reply, command,
        })
    }

    unsafe fn continue_service_step(
        &mut self,
        step: HostedIrqServiceStep,
    ) -> Result<crate::spawn_hosts::HostedIrqExchangeMessage, nt_status::NtStatus> {
        use crate::spawn_hosts::shared_ingress::owner::runtime::{self, PhysicalDomain, PhysicalSourceKind};
        let lane = self.lane(step.lane_index)?;
        let service = step.cursor.service();
        let command = step.command;
        let identity = step.cursor.lane();
        let domain = HostedDomainIdentity {
            domain_id: nt_io_manager::HostedDomainId(identity.domain_id),
            cookie: identity.domain_cookie,
        };
        let current = lane_view_for_domain(lane.projection_instance, domain,
            identity.lane_generation).ok();
        let owned = self.lanes.get(step.lane_index).is_some_and(|state| {
                state.transaction == step.cursor.transaction()
                    && state.parked_services.last() == Some(&service)
            })
            && current.is_some_and(|live| {
                live.identity == identity && live.arena_va == lane.arena_va
                    && live.channel.tcb == lane.channel.tcb
                    && live.channel.pml4 == lane.channel.pml4
                    && live.channel.ingress_route == Some(step.route)
                    && live.channel.reply_cap == step.reply
                    && live.badge == lane.badge
            })
            && lane.identity == identity
            && lane.channel.ingress_route == Some(step.route)
            && lane.channel.reply_cap == step.reply
            && step.route.badge() == lane.badge
            && step.route.endpoint() == lane.channel.fault_ep
            && runtime::current_reply(step.route).ok() == Some(step.reply)
            && runtime::physical_source(step.route).is_ok_and(|source| {
                source.kind == PhysicalSourceKind::Interrupt(identity)
                    && source.domain == PhysicalDomain::Hosted(domain)
                    && source.tcb == lane.channel.tcb
                    && source.pml4 == lane.channel.pml4
            });
        if !owned {
            if current.is_some_and(|live| live.arena_va == lane.arena_va) {
                self.record_fault(step.lane_index, service,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x5352_4f57, 0, 0, step.cursor.parent().transport_words());
            } else if let Some(row) = hosted_irq_lanes_mut().iter_mut()
                .find(|row| row.identity == identity)
            {
                row.state = HostedIrqLaneState::Quarantined;
            }
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        let arena = lane.arena();
        let result = self.execute_service(step.lane_index, service, command);
        let parked = self.lanes[step.lane_index].parked_services.pop();
        if parked != Some(service) {
            self.record_fault(
                step.lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                0x5352_4c46,
                0,
                0,
                step.cursor.parent().transport_words(),
            );
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if result.faulted {
            trace_hosted_irq_service_failure(lane, command, result.status);
            self.record_fault(
                step.lane_index,
                service,
                nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
                result.status as u32 as u64,
                0,
                command.service_id,
                command.arguments[..4].try_into().unwrap_or([0; 4]),
            );
        }
        if result.status == STATUS_SUCCESS
            && command.kind == nt_hosted_runtime::HostedIrqServiceKind::ClassServiceRequest
            && !self.class_acks.iter().any(|receipt| {
                receipt.lane == lane.identity && receipt.token == service
            })
        {
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
        if let Err(error) = arena.service[service.depth as usize]
            .root_complete(&arena.control, lane.identity, service, result)
        {
            if let Some(index) = self.class_acks.iter().position(|receipt| {
                receipt.lane == lane.identity && receipt.token == service
            }) {
                self.quarantine_class_ack(index);
            }
            return Err(arena_status(error));
        }
        let exchange = self.exchange(step.lane_index, service);
        if command.kind == nt_hosted_runtime::HostedIrqServiceKind::DeferredDereference {
            // Only the worker's acknowledgement of this exact service releases a deferred final
            // dereference to its PASSIVE_LEVEL drain; an uncertain exchange parks it for good.
            let acknowledged = exchange.is_ok()
                && arena.service[service.depth as usize]
                    .root_acknowledged(lane.identity, service)
                    == Ok(true);
            hosted_driver_event_reference::observe_lane_acknowledgement(
                lane.identity,
                service,
                acknowledged,
            );
        }
        if let Some(index) = self.class_acks.iter().position(|receipt| {
            receipt.lane == lane.identity && receipt.token == service
        }) {
            if exchange.is_err() || self.retire_class_ack(index, lane).is_err() {
                if let Some(index) = self.class_acks.iter().position(|receipt| {
                    receipt.lane == lane.identity && receipt.token == service
                }) {
                    self.quarantine_class_ack(index);
                }
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
        }
        exchange
    }

    unsafe fn drive_dispatch(
        &mut self,
        lane_index: usize,
        dispatch: nt_hosted_runtime::HostedIrqArenaToken,
    ) -> Result<nt_hosted_runtime::HostedIrqArenaResult, nt_status::NtStatus> {
        let lane = self.lane(lane_index).map_err(|status| {
            trace_irq_broker_step_failure(b"dispatch-lane", None, dispatch, None, status,
                [lane_index as u64, 0, 0]);
            status
        })?;
        let mut message = self.exchange(lane_index, dispatch).map_err(|status| {
            trace_irq_broker_step_failure(b"dispatch-initial-exchange", Some(lane), dispatch,
                None, status, [0; 3]);
            status
        })?;
        loop {
            let token = match message {
                crate::spawn_hosts::HostedIrqExchangeMessage::Token(token) => token,
                crate::spawn_hosts::HostedIrqExchangeMessage::Ready
                | crate::spawn_hosts::HostedIrqExchangeMessage::Wall => {
                    self.record_fault(
                        lane_index,
                        dispatch,
                        nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                        0x4452_5645,
                        0,
                        0,
                        [0; 4],
                    );
                    trace_irq_broker_step_failure(b"dispatch-ready-or-wall", Some(lane),
                        dispatch, None, nt_status::NtStatus::INVALID_DEVICE_REQUEST,
                        [if message == crate::spawn_hosts::HostedIrqExchangeMessage::Ready {
                            1
                        } else { 2 }, 0, 0]);
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
            };
            if token == dispatch {
                let arena = lane.arena();
                let result = arena.dispatch[dispatch.depth as usize]
                    .root_completion(lane.identity, dispatch)
                    .map_err(|error| {
                        let status = arena_status(error);
                        trace_irq_broker_step_failure(b"dispatch-completion", Some(lane),
                            dispatch, None, status, [0; 3]);
                        status
                    })?;
                arena.dispatch[dispatch.depth as usize]
                    .root_acknowledge(&arena.control, lane.identity, dispatch)
                    .map_err(|error| {
                        let status = arena_status(error);
                        trace_irq_broker_step_failure(b"dispatch-ack", Some(lane),
                            dispatch, None, status, [0; 3]);
                        status
                    })?;
                return Ok(result);
            }
            if token.direction != nt_hosted_runtime::HostedIrqLaneDirection::Service {
                self.record_fault(
                    lane_index,
                    token,
                    nt_hosted_runtime::HostedIrqFaultKind::Protocol,
                    0x4453_544b,
                    0,
                    0,
                    dispatch.transport_words(),
                );
                trace_irq_broker_step_failure(b"dispatch-token-direction", Some(lane),
                    dispatch, Some(token), nt_status::NtStatus::INVALID_DEVICE_REQUEST,
                    [token.direction as u32 as u64, 0, 0]);
                return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
            }
            message = self.service_and_resume(lane_index, dispatch, token).map_err(|status| {
                trace_irq_broker_step_failure(b"dispatch-service-resume", Some(lane), dispatch,
                    Some(token), status, [0; 3]);
                status
            })?;
        }
    }

    unsafe fn release_service_locks(&mut self) -> Result<(), nt_status::NtStatus> {
        let mut first_error = None;
        while let Some(lease) = self.service_locks.pop() {
            if let Err(status) = release_hosted_irq_actual_lock_lease(lease) {
                if first_error.is_none() {
                    first_error = Some(status);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn trace_irq_contention(
    reason: &[u8],
    connection: HostedIrqConnection,
    lane: HostedIrqLaneView,
    holder: Option<InterruptActualLockLease>,
    arena: Option<nt_hosted_runtime::HostedIrqContentionSnapshot>,
) {
    static TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
    if TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 16 { return; }
    print_str(b"[hosted-irq-contention] reason=");
    print_str(reason);
    print_str(b" interrupt/connection/vector=");
    print_u64(connection.route.tokens.interrupt_id);
    print_str(b"/");
    print_u64(connection.rundown.identity().connection_id);
    print_str(b"/");
    print_u64(connection.route.tokens.vector as u64);
    print_str(b" lane=");
    print_u64(lane.identity.domain_id);
    print_str(b"/");
    print_u64(lane.identity.domain_cookie);
    print_str(b"/");
    print_u64(lane.identity.lane_generation);
    print_str(b" lock=");
    print_hex64(connection.actual_lock.lock_token);
    print_str(b"/");
    print_u64(connection.actual_lock.generation);
    print_str(if reason == b"arena-transaction" {
        b" attempt-lock="
    } else {
        b" held-lock="
    });
    if let Some(holder) = holder {
        print_u64(holder.owner.owner_domain);
        print_str(b"/");
        print_u64(holder.owner.owner_cookie);
        print_str(b"/");
        print_u64(holder.owner.connection_id);
        print_str(b"/");
        print_u64(holder.owner.grant_generation);
        print_str(b"/");
        print_u64(holder.sequence);
    } else {
        print_str(b"none");
    }
    print_str(b" active-arena=");
    if let Some(arena) = arena {
        print_u64(arena.active_raw);
        print_str(b"/");
        print_u64(arena.class_raw as u64);
        print_str(b"/");
        print_u64(arena.current_irql as u64);
        print_str(b" masks=");
        print_hex(arena.dispatch_mask);
        print_str(b"/");
        print_hex(arena.service_mask);
        print_str(b"/");
        print_hex(arena.dispatch_running_mask);
        print_str(b"/");
        print_hex(arena.service_running_mask);
    } else {
        print_str(b"unavailable");
    }
    print_str(b"\n");
}

/// Attribute only refused IRQ broker steps to their exact lane, Reply and arena tokens.
/// Slots bound independent lanes so a noisy failure cannot hide another lane's first refusal.
fn trace_irq_broker_step_failure(
    stage: &[u8], lane: Option<HostedIrqLaneView>,
    parent: nt_hosted_runtime::HostedIrqArenaToken,
    service: Option<nt_hosted_runtime::HostedIrqArenaToken>,
    status: nt_status::NtStatus, detail: [u64; 3],
) {
    static COUNTS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
    let slot = lane.map_or(0, |lane| lane.identity.domain_id as usize % COUNTS.len());
    let count = COUNTS[slot].fetch_add(1, Ordering::Relaxed) + 1;
    if count > 16 && !count.is_power_of_two() { return; }
    print_str(b"[hosted-irq-broker-step] stage="); print_str(stage);
    print_str(b" n="); print_u64(count);
    print_str(b" lane/domain/cookie/gen/tcb/reply=");
    for value in [lane.map_or(0, |lane| lane.projection_instance as u64),
        lane.map_or(0, |lane| lane.identity.domain_id),
        lane.map_or(0, |lane| lane.identity.domain_cookie),
        lane.map_or(0, |lane| lane.identity.lane_generation),
        lane.map_or(0, |lane| lane.channel.tcb),
        lane.map_or(0, |lane| lane.channel.reply_cap)] {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b" parent=");
    for value in parent.transport_words() { print_str(b"/"); print_hex_u64(value); }
    print_str(b" service=");
    for value in service.map_or([0; 4], |token| token.transport_words()) {
        print_str(b"/"); print_hex_u64(value);
    }
    print_str(b" status=0x"); print_hex(status.raw() as u32);
    print_str(b" detail=");
    for value in detail { print_str(b"/"); print_hex_u64(value); }
    print_str(b"\n");
}

pub(super) unsafe fn dispatch_interrupt(
    connection: HostedIrqConnection,
) -> Result<HostedIrqRootDispatchOutcome, nt_status::NtStatus> {
    validate_hosted_irq_actual_lock(connection).map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"actual-lock-validation", connection, status, [0; 3]);
        status
    })?;
    let lane = lane_view(connection).map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"lane-view", connection, status, [0; 3]);
        status
    })?;
    let mut lanes = Vec::new();
    lanes
        .try_reserve_exact(1)
        .map_err(|_| {
            let status = nt_status::NtStatus::INSUFFICIENT_RESOURCES;
            trace_hosted_irq_dispatch_refusal(b"lane-reserve", connection, status, [0; 3]);
            status
        })?;
    let outer_lock = match hosted_irq_actual_locks_mut()
        .acquire(connection.actual_lock, connection.rundown.identity())
    {
        Ok(lease) => lease,
        Err(InterruptActualLockError::Busy) => {
            let holder = hosted_irq_actual_locks_mut()
                .held_lease(connection.actual_lock).ok().flatten();
            let arena = lane.arena().control
                .root_contention_snapshot(lane.identity).ok();
            trace_irq_contention(b"actual-lock", connection, lane, holder, arena);
            return Ok(HostedIrqRootDispatchOutcome::DeferredBusy)
        }
        Err(error) => {
            let status = hosted_irq_actual_lock_status(error);
            trace_hosted_irq_dispatch_refusal(b"actual-lock-acquire", connection, status, [0; 3]);
            return Err(status);
        }
    };
    let arena = lane.arena();
    let transaction = match arena.control.root_begin_transaction(
        lane.identity,
        nt_hosted_runtime::HostedIrqTransactionClass::Interrupt,
    ) {
        Ok(transaction) => transaction,
        Err(nt_hosted_runtime::HostedIrqArenaError::Busy) => {
            // The lease is this attempt's lock, not the competing arena owner.
            let holder = Some(outer_lock);
            let snapshot = arena.control.root_contention_snapshot(lane.identity).ok();
            release_hosted_irq_actual_lock_lease(outer_lock).map_err(|status| {
                trace_hosted_irq_dispatch_refusal(b"busy-lock-release", connection, status, [0; 3]);
                status
            })?;
            trace_irq_contention(b"arena-transaction", connection, lane, holder, snapshot);
            return Ok(HostedIrqRootDispatchOutcome::DeferredBusy);
        }
        Err(error) => {
            release_hosted_irq_actual_lock_lease(outer_lock).map_err(|status| {
                trace_hosted_irq_dispatch_refusal(b"arena-lock-release", connection, status, [0; 3]);
                status
            })?;
            let status = arena_status(error);
            trace_hosted_irq_dispatch_refusal(b"arena-begin", connection, status, [0; 3]);
            return Err(status);
        }
    };
    let command = nt_hosted_runtime::HostedIrqDispatchCommand {
        kind: nt_hosted_runtime::HostedIrqDispatchKind::InterruptService,
        work_id: connection.route.tokens.interrupt_id,
        routine: connection.route.tokens.service_routine_token,
        object: connection.interrupt_object,
        context: connection.route.tokens.service_context_token,
        entry_irql: connection.route.tokens.irql,
        synchronize_irql: connection.route.tokens.synchronize_irql,
        grant: connection.grant,
        argument_count: 0,
        arguments: [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP],
    };
    let dispatch = match arena.dispatch[0].root_publish(
        &arena.control,
        lane.identity,
        transaction,
        0,
        command,
    ) {
        Ok(token) => token,
        Err(error) => {
            let _ = arena.control.root_finish_transaction(lane.identity, transaction);
            release_hosted_irq_actual_lock_lease(outer_lock).map_err(|status| {
                trace_hosted_irq_dispatch_refusal(b"publish-lock-release", connection, status, [0; 3]);
                status
            })?;
            let status = arena_status(error);
            trace_hosted_irq_dispatch_refusal(b"publish", connection, status, [0; 3]);
            return Err(status);
        }
    };
    lanes.push(HostedIrqActiveLane {
        lane,
        transaction,
        owns_transaction: false,
        parked_services: Vec::new(),
    });
    let mut session = HostedIrqRootSession {
        lanes,
        call_frames: Vec::new(),
        outer_lock: Some(outer_lock),
        dpc_grant: None,
        dpc_resource: None,
        service_locks: Vec::new(),
        class_acks: Vec::new(),
    };
    let result = session.drive_dispatch(0, dispatch);
    let dispatch_faulted = result
        .as_ref()
        .is_ok_and(|result| result.faulted || result.status != STATUS_SUCCESS);
    if dispatch_faulted {
        let status = result.as_ref().map(|result| result.status).unwrap_or(0);
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::WorkerFault,
            status as u32 as u64,
            0,
            connection.route.tokens.service_routine_token,
            [connection.interrupt_object, connection.grant.grant_id, 0, 0],
        );
    }
    let leaked_service_lock = !session.service_locks.is_empty();
    let leaked_recursive_state = !session.call_frames.is_empty() || session.lanes.len() != 1;
    let leaked_class_callback = session.quarantine_unacknowledged_class_callbacks();
    let service_release = session.release_service_locks();
    if leaked_service_lock {
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
            0x4c4b_4c4b,
            0,
            0,
            [0; 4],
        );
    }
    if leaked_recursive_state {
        session.record_fault(
            0,
            dispatch,
            nt_hosted_runtime::HostedIrqFaultKind::ServiceFault,
            0x4341_4c4c,
            0,
            0,
            [
                session.call_frames.len() as u64,
                session.lanes.len() as u64,
                0,
                0,
            ],
        );
    }
    let finish = arena
        .control
        .root_finish_transaction(lane.identity, transaction)
        .map_err(arena_status);
    let outer_release = session
        .outer_lock
        .take()
        .map_or(Ok(()), |lease| release_hosted_irq_actual_lock_lease(lease));
    let result = result.map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"drive-dispatch", connection, status, [0; 3]);
        status
    })?;
    service_release.map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"service-lock-release", connection, status, [0; 3]);
        status
    })?;
    finish.map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"arena-finish", connection, status, [0; 3]);
        status
    })?;
    outer_release.map_err(|status| {
        trace_hosted_irq_dispatch_refusal(b"outer-lock-release", connection, status, [0; 3]);
        status
    })?;
    if leaked_service_lock || leaked_recursive_state || leaked_class_callback || dispatch_faulted {
        let status = nt_status::NtStatus::UNSUCCESSFUL;
        trace_hosted_irq_dispatch_refusal(b"completion-state", connection, status,
            [u64::from(leaked_service_lock), u64::from(leaked_recursive_state),
                u64::from(leaked_class_callback) | (u64::from(dispatch_faulted) << 1)]);
        return Err(status);
    }
    Ok(HostedIrqRootDispatchOutcome::Completed(result))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedDpcRootDispatchOutcome {
    Completed,
    DeferredBusy,
}

static HOSTED_DPC_FAILURE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
static HOSTED_IRQ_SERVICE_FAILURE_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
fn trace_hosted_irq_service_failure(
    lane: HostedIrqLaneView,
    command: nt_hosted_runtime::HostedIrqServiceCommand,
    status: i32,
) {
    if HOSTED_IRQ_SERVICE_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-irq-service-failure] source=");
    print_u64(lane.identity.domain_id);
    print_str(b"/");
    print_u64(lane.identity.domain_cookie);
    print_str(b"/");
    print_u64(lane.identity.lane_generation);
    print_str(b" kind=");
    print_u64(command.kind as u32 as u64);
    print_str(b" service=0x");
    print_hex64(command.service_id);
    print_str(b" target=");
    print_u64(command.target_domain_id);
    print_str(b"/");
    print_u64(command.target_domain_cookie);
    print_str(b" authority=");
    print_u64(command.authority_cookie);
    print_str(b" grant=");
    print_u64(command.grant.owner_domain_id);
    print_str(b"/");
    print_u64(command.grant.owner_domain_cookie);
    print_str(b"/");
    print_u64(command.grant.grant_id);
    print_str(b"/");
    print_u64(command.grant.grant_generation);
    print_str(b" status=0x");
    print_hex(status as u32);
    print_str(b"\n");
}

fn trace_hosted_dpc_owner_failure_stage(
    owner: HostedDpcOwner,
    stage: &[u8],
    status: nt_status::NtStatus,
) {
    if HOSTED_DPC_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-dpc-failure] domain=");
    print_u64(owner.domain_id);
    print_str(b" cookie=");
    print_u64(owner.domain_cookie);
    print_str(b" lane-generation=");
    print_u64(owner.lane_generation);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}

fn trace_hosted_dpc_failure_stage(
    lane: HostedIrqLaneView,
    activation: HostedDpcActivation,
    stage: &[u8],
    status: nt_status::NtStatus,
) {
    if HOSTED_DPC_FAILURE_TRACE_COUNT.fetch_add(1, Ordering::Relaxed) >= 32 {
        return;
    }
    print_str(b"[hosted-dpc-failure] domain=");
    print_u64(lane.identity.domain_id);
    print_str(b" cookie=");
    print_u64(lane.identity.domain_cookie);
    print_str(b" lane-generation=");
    print_u64(lane.identity.lane_generation);
    print_str(b" dpc=0x");
    print_hex64(activation.identity.dpc_token);
    print_str(b" generation=");
    print_u64(activation.identity.generation);
    print_str(b" sequence=");
    print_u64(activation.sequence);
    print_str(b" routine=0x");
    print_hex64(activation.routine);
    print_str(b" stage=");
    print_str(stage);
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}

unsafe fn lane_view_for_dpc_owner(
    owner: HostedDpcOwner,
) -> Result<HostedIrqLaneView, nt_status::NtStatus> {
    let (projection_instance, domain) = hosted_irq_lanes()
        .and_then(|lanes| {
            lanes.iter().find(|lane| {
                lane.identity.domain_id == owner.domain_id
                    && lane.identity.domain_cookie == owner.domain_cookie
                    && lane.identity.lane_generation == owner.lane_generation
                    && lane.state == HostedIrqLaneState::Ready
            })
        })
        .map(|lane| (lane.projection_instance, lane.domain))
        .ok_or(nt_status::NtStatus::DEVICE_NOT_CONNECTED)?;
    lane_view_for_domain(projection_instance, domain, owner.lane_generation)
}

unsafe fn abort_dpc_before_dispatch(
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    activation: HostedDpcActivation,
    exec_dpc: u64,
) -> Result<(), nt_status::NtStatus> {
    write_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *mut u8, 1);
    abort_dpc_transaction(lane, transaction, activation)
}

unsafe fn abort_dpc_transaction(
    lane: HostedIrqLaneView,
    transaction: nt_hosted_runtime::HostedIrqTransaction,
    activation: HostedDpcActivation,
) -> Result<(), nt_status::NtStatus> {
    let abort = hosted_dpcs_mut()
        .abort(activation)
        .map_err(hosted_dpc_status);
    let finish = lane
        .arena()
        .control
        .root_finish_transaction(lane.identity, transaction)
        .map_err(arena_status);
    abort.and(finish)
}

unsafe fn dispatch_next_dpc(
    owner: HostedDpcOwner,
) -> Result<HostedDpcRootDispatchOutcome, nt_status::NtStatus> {
    let lane = match lane_view_for_dpc_owner(owner) {
        Ok(lane) => lane,
        Err(status) => {
            trace_hosted_dpc_owner_failure_stage(owner, b"lane", status);
            return Err(status);
        }
    };
    let mut lanes = Vec::new();
    lanes
        .try_reserve_exact(1)
        .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
    // The DPC stays queued while a stopped holder owns its instance's pool: at DISPATCH_LEVEL
    // the lane's allocator could otherwise only wait on a thread that cannot run.
    if instance(lane.projection_instance)
        .is_some_and(|inst| !super::hosted_instance_pool_quiescent(inst.exec_pool_va))
    {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    // Nor over a lane holding the device-reply lock across a root Call: the DPC's own device
    // services would wait on it. The holder's release wakes root for the next pass (#420).
    if instance(lane.projection_instance)
        .is_some_and(|inst| !super::hosted_device_reply_dpc_may_start(inst.exec_pool_va))
    {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    // The domain is one processor: no DPC starts while one of its lanes is stopped at
    // DISPATCH_LEVEL holding a spin lock across a root call (#423).
    if !super::hosted_domain_dpc_may_start(owner.domain_id, owner.domain_cookie) {
        return Ok(HostedDpcRootDispatchOutcome::DeferredBusy);
    }
    let arena = lane.arena();
    let transaction = match arena.control.root_begin_transaction(
        lane.identity,
        nt_hosted_runtime::HostedIrqTransactionClass::Dpc,
    ) {
        Ok(transaction) => transaction,
        Err(nt_hosted_runtime::HostedIrqArenaError::Busy) => {
            super::trace_connect_dpc_probe(13, owner.domain_id,
                owner.domain_cookie, owner.lane_generation);
            if let Ok(snapshot) = arena.control.root_contention_snapshot(lane.identity) {
                super::trace_connect_dpc_probe(14, snapshot.active_raw,
                    u64::from(snapshot.class_raw), u64::from(snapshot.current_irql));
                super::trace_connect_dpc_probe(15, u64::from(snapshot.dispatch_mask),
                    u64::from(snapshot.service_mask),
                    u64::from(snapshot.dispatch_running_mask));
            }
            return Ok(HostedDpcRootDispatchOutcome::DeferredBusy)
        }
        Err(error) => {
            let status = arena_status(error);
            trace_hosted_dpc_owner_failure_stage(owner, b"transaction", status);
            return Err(status);
        }
    };
    let activation = match hosted_dpcs_mut().begin_next(owner) {
        Ok(Some(activation)) => activation,
        Ok(None) => {
            if let Err(error) = arena
                .control
                .root_finish_transaction(lane.identity, transaction)
            {
                let status = arena_status(error);
                trace_hosted_dpc_owner_failure_stage(owner, b"empty-finish", status);
                return Err(status);
            }
            return Ok(HostedDpcRootDispatchOutcome::Completed);
        }
        Err(error) => {
            let status = hosted_dpc_status(error);
            trace_hosted_dpc_owner_failure_stage(owner, b"activation", status);
            arena
                .control
                .root_finish_transaction(lane.identity, transaction)
                .map_err(arena_status)?;
            return Err(status);
        }
    };
    super::hosted_dpc_transition_trace::record(
        7, Some(owner), activation.identity.dpc_token, activation.identity.generation,
        activation.sequence, STATUS_SUCCESS, 0, 0,
    );
    let inst = match instance(lane.projection_instance) {
        Some(inst) => inst,
        None => {
            trace_hosted_dpc_failure_stage(
                lane,
                activation,
                b"instance",
                nt_status::NtStatus::DEVICE_NOT_CONNECTED,
            );
            abort_dpc_transaction(lane, transaction, activation)?;
            return Err(nt_status::NtStatus::DEVICE_NOT_CONNECTED);
        }
    };
    if let Err(status) = prepare_hosted_dpc_resource_projection(
        activation.resource, lane.projection_instance, lane.shared_va, lane.cnode,
    ) {
        trace_hosted_dpc_failure_stage(lane, activation, b"resource", status);
        abort_dpc_transaction(lane, transaction, activation)?;
        return Err(status);
    }
    let exec_dpc = match hosted_driver_component_object_exec_va(
        lane.projection_instance,
        inst,
        activation.identity.dpc_token,
        KDPC_SIZE,
    ) {
        Some(exec_dpc) => exec_dpc,
        None => {
            trace_hosted_dpc_failure_stage(
                lane,
                activation,
                b"object-map",
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            );
            abort_dpc_transaction(lane, transaction, activation)?;
            return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        }
    };
    if read_unaligned((exec_dpc + KDPC_DEFERRED_ROUTINE_OFFSET) as *const u64)
        != activation.routine
        || read_unaligned((exec_dpc + KDPC_DEFERRED_CONTEXT_OFFSET) as *const u64)
            != activation.deferred_context
        || read_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *const u8) == 0
    {
        trace_hosted_dpc_failure_stage(
            lane,
            activation,
            b"object-state",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        );
        abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    let Some(grant) = nt_hosted_runtime::HostedIrqGrantIdentity::for_lane(
        lane.identity,
        activation.identity.generation,
    ) else {
        trace_hosted_dpc_failure_stage(
            lane,
            activation,
            b"grant",
            nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        );
        abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    };
    let mut arguments = [0; nt_hosted_runtime::HOSTED_IRQ_ARENA_ARGUMENT_CAP];
    arguments[0] = activation.system_argument1;
    arguments[1] = activation.system_argument2;
    let command = nt_hosted_runtime::HostedIrqDispatchCommand {
        kind: nt_hosted_runtime::HostedIrqDispatchKind::DeferredProcedure,
        work_id: activation.sequence,
        routine: activation.routine,
        object: activation.identity.dpc_token,
        context: activation.deferred_context,
        entry_irql: DISPATCH_LEVEL,
        synchronize_irql: DISPATCH_LEVEL,
        grant,
        argument_count: 2,
        arguments,
    };
    let dispatch = match arena.dispatch[0].root_publish(
        &arena.control,
        lane.identity,
        transaction,
        0,
        command,
    ) {
        Ok(dispatch) => dispatch,
        Err(error) => {
            trace_hosted_dpc_failure_stage(lane, activation, b"publish", arena_status(error));
            abort_dpc_before_dispatch(lane, transaction, activation, exec_dpc)?;
            return Err(arena_status(error));
        }
    };
    write_unaligned((exec_dpc + KDPC_QUEUED_OFFSET) as *mut u8, 0);

    lanes.push(HostedIrqActiveLane {
        lane,
        transaction,
        owns_transaction: false,
        parked_services: Vec::new(),
    });
    let mut session = HostedIrqRootSession {
        lanes,
        call_frames: Vec::new(),
        outer_lock: None,
        dpc_grant: Some((lane.identity, grant)),
        dpc_resource: activation.resource,
        service_locks: Vec::new(),
        class_acks: Vec::new(),
    };
    let result = session.drive_dispatch(0, dispatch);
    super::hosted_dpc_transition_trace::record(
        8, Some(owner), activation.identity.dpc_token, activation.identity.generation,
        activation.sequence,
        match &result { Ok(result) => result.status, Err(status) => status.raw() },
        0, 0,
    );
    let leaked_service_lock = !session.service_locks.is_empty();
    let leaked_recursive_state = !session.call_frames.is_empty() || session.lanes.len() != 1;
    let leaked_class_callback = session.quarantine_unacknowledged_class_callbacks();
    let service_release = session.release_service_locks();
    let finish = arena
        .control
        .root_finish_transaction(lane.identity, transaction)
        .map_err(arena_status);
    let complete = hosted_dpcs_mut()
        .complete(activation)
        .map_err(hosted_dpc_status);
    let result = match result {
        Ok(result) => result,
        Err(status) => {
            trace_hosted_dpc_failure_stage(lane, activation, b"dispatch", status);
            return Err(status);
        }
    };
    if let Err(status) = service_release {
        trace_hosted_dpc_failure_stage(lane, activation, b"service-release", status);
        return Err(status);
    }
    if let Err(status) = finish {
        trace_hosted_dpc_failure_stage(lane, activation, b"finish", status);
        return Err(status);
    }
    if let Err(status) = complete {
        trace_hosted_dpc_failure_stage(lane, activation, b"complete", status);
        return Err(status);
    }
    if leaked_service_lock
        || leaked_recursive_state
        || leaked_class_callback
        || result.faulted
        || result.status != STATUS_SUCCESS
        || result.value_count != 0
    {
        let status = if result.status == STATUS_SUCCESS {
            nt_status::NtStatus::UNSUCCESSFUL
        } else {
            nt_status::NtStatus(result.status)
        };
        trace_hosted_dpc_failure_stage(lane, activation, b"result", status);
        return Err(status);
    }
    let deliveries = read_volatile((lane.shared_va + SH_DPC_DELIVERIES) as *const u64);
    write_volatile(
        (lane.shared_va + SH_DPC_DELIVERIES) as *mut u64,
        deliveries.saturating_add(1),
    );
    Ok(HostedDpcRootDispatchOutcome::Completed)
}

pub(super) unsafe fn drain_dpcs(owner: HostedDpcOwner) -> Result<u64, nt_status::NtStatus> {
    let budget = hosted_dpcs_mut().queued_count(owner);
    let mut delivered = 0u64;
    for _ in 0..budget {
        match dispatch_next_dpc(owner)? {
            HostedDpcRootDispatchOutcome::Completed => {
                delivered = delivered.saturating_add(1);
            }
            HostedDpcRootDispatchOutcome::DeferredBusy => break,
        }
    }
    Ok(delivered)
}
