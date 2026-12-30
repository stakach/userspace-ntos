use crate::*;
use alloc::vec::Vec;
use nt_pnp_context::native_cutover_admission::{CutoverPhase, DeferredVideoOwner};

static ACTIVE_HOSTED_START_BATCH_DRIVES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);
static BOOT_AHCI_GRANT_TRACE: core::sync::atomic::AtomicU32 =
    core::sync::atomic::AtomicU32::new(0);

fn trace_boot_ahci_grant_once(bit: u32, phase: &[u8]) {
    if BOOT_AHCI_GRANT_TRACE.fetch_or(bit, core::sync::atomic::Ordering::Relaxed) & bit == 0 {
        print_str(b"[boot-ahci-grant] ");
        print_str(phase);
        print_str(b"\n");
    }
}

struct ActiveHostedStartBatchDrive;

impl ActiveHostedStartBatchDrive {
    fn enter() -> Self {
        ACTIVE_HOSTED_START_BATCH_DRIVES.fetch_add(1, core::sync::atomic::Ordering::AcqRel);
        Self
    }
}

impl Drop for ActiveHostedStartBatchDrive {
    fn drop(&mut self) {
        assert_ne!(
            ACTIVE_HOSTED_START_BATCH_DRIVES.fetch_sub(1, core::sync::atomic::Ordering::AcqRel),
            0,
        );
    }
}

pub(crate) fn hosted_start_batch_drive_active() -> bool {
    ACTIVE_HOSTED_START_BATCH_DRIVES.load(core::sync::atomic::Ordering::Acquire) != 0
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostedPnpStartTrace {
    BootService,
    DemandStart,
    ConfigPnp,
}

#[derive(Clone, Copy)]
pub(crate) struct HostedPnpStartOptions {
    pub(crate) trace: HostedPnpStartTrace,
    reuse_existing_stack: bool,
}

impl HostedPnpStartOptions {
    pub(crate) const fn boot_service() -> Self {
        Self {
            trace: HostedPnpStartTrace::BootService,
            reuse_existing_stack: false,
        }
    }

    pub(crate) const fn demand_start() -> Self {
        Self {
            trace: HostedPnpStartTrace::DemandStart,
            reuse_existing_stack: false,
        }
    }

    pub(crate) const fn config_pnp() -> Self {
        Self {
            trace: HostedPnpStartTrace::ConfigPnp,
            reuse_existing_stack: false,
        }
    }

    pub(crate) const fn rebalance() -> Self {
        Self {
            trace: HostedPnpStartTrace::DemandStart,
            reuse_existing_stack: true,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct HostedPnpStartReport {
    pub(crate) driver_ready_for_pnp: bool,
    pub(crate) add_device: bool,
    pub(crate) start_ok: bool,
    pub(crate) resource_granted: bool,
    pub(crate) mmio_mapped: bool,
    pub(crate) interrupt_connected: bool,
    pub(crate) interrupt_delivered: bool,
    pub(crate) dpc_delivered: bool,
    pub(crate) dma_adapter: bool,
    pub(crate) dma_common: bool,
    pub(crate) io_port_out32: bool,
    pub(crate) root_started: bool,
    pub(crate) video_route_published: bool,
    pub(crate) attempted: u64,
    pub(crate) terminal: u64,
    pub(crate) add_device_count: u64,
    pub(crate) started: u64,
    pub(crate) failed: u64,
    pub(crate) pending: u64,
    pub(crate) pending_observed: u64,
    pub(crate) indeterminate: u64,
    pub(crate) resource_granted_count: u64,
    pub(crate) mmio_mapped_count: u64,
    pub(crate) interrupt_connected_count: u64,
    pub(crate) interrupt_delivered_count: u64,
    pub(crate) dpc_delivered_count: u64,
    pub(crate) dma_adapter_count: u64,
    pub(crate) dma_common_count: u64,
    pub(crate) io_port_out32_count: u64,
    pub(crate) root_started_count: u64,
    pub(crate) video_route_attempted_count: u64,
    pub(crate) video_route_published_count: u64,
    pub(crate) first_error: u32,
    pub(crate) first_indeterminate: u32,
}

impl HostedPnpStartReport {
    pub(crate) fn merge(&mut self, other: Self) {
        self.driver_ready_for_pnp |= other.driver_ready_for_pnp;
        self.add_device |= other.add_device;
        self.start_ok |= other.start_ok;
        self.resource_granted |= other.resource_granted;
        self.mmio_mapped |= other.mmio_mapped;
        self.interrupt_connected |= other.interrupt_connected;
        self.interrupt_delivered |= other.interrupt_delivered;
        self.dpc_delivered |= other.dpc_delivered;
        self.dma_adapter |= other.dma_adapter;
        self.dma_common |= other.dma_common;
        self.io_port_out32 |= other.io_port_out32;
        self.root_started |= other.root_started;
        self.video_route_published |= other.video_route_published;
        macro_rules! add {
            ($($field:ident),+ $(,)?) => {
                $(self.$field = self.$field.saturating_add(other.$field);)+
            };
        }
        add!(
            attempted,
            terminal,
            add_device_count,
            started,
            failed,
            pending,
            pending_observed,
            indeterminate,
            resource_granted_count,
            mmio_mapped_count,
            interrupt_connected_count,
            interrupt_delivered_count,
            dpc_delivered_count,
            dma_adapter_count,
            dma_common_count,
            io_port_out32_count,
            root_started_count,
            video_route_attempted_count,
            video_route_published_count,
        );
        if self.first_error == 0 {
            self.first_error = other.first_error;
        }
        if self.first_indeterminate == 0 {
            self.first_indeterminate = other.first_indeterminate;
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostedPnpStartBatchFailure {
    pub(crate) status: nt_status::NtStatus,
    pub(crate) teardown_blocked: bool,
}

pub(crate) enum OwnedHostedPnpStartProgress {
    AwaitingCompletion,
    Complete(Result<HostedPnpStartReport, HostedPnpStartBatchFailure>),
    OwnershipLost(HostedPnpStartBatchFailure),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostedPnpWaitStage {
    BootstrapPredecessor,
    AddDevice,
    /// The devnode's AddDevice is uncertain and failed (#420); its parent stays fenced.
    AddDeviceFailed,
    /// The devnode's AddDevice waits on a CONNECT quarantined for good (#382 S4f). Its parent
    /// stays parked with its Reply; the devnode is not failed.
    AddDeviceConnectHung,
    Relations,
    FilterAdmission,
    FilterCompletion,
    GrantAdmission,
    StartCompletion,
    DevnodeAdmission,
}

impl HostedPnpWaitStage {
    pub(crate) const fn label(self) -> &'static [u8] {
        match self {
            Self::BootstrapPredecessor => b"bootstrap-predecessor",
            Self::AddDevice => b"add-device",
            Self::AddDeviceFailed => b"add-device-failed",
            Self::AddDeviceConnectHung => b"add-device-connect-hung",
            Self::Relations => b"relations",
            Self::FilterAdmission => b"filter-admission",
            Self::FilterCompletion => b"filter-completion",
            Self::GrantAdmission => b"grant-admission",
            Self::StartCompletion => b"start-completion",
            Self::DevnodeAdmission => b"devnode-admission",
        }
    }
}

/// A parked AddDevice hung on a CONNECT that never returns (#382 S4f). NT runs every PnP
/// device action on one worker; that AddDevice holds it, so no other enumeration, START,
/// rebalance or removal advances, while all non-PnP work keeps running. The hang is for
/// good: its quarantined CONNECT keeps its owners and never settles. The owner of the PnP
/// batches holds it as `pnp_freeze`, and every drive reads it from there.
pub(crate) struct HungAddDevice {
    pub(crate) devnode: alloc::string::String,
    pub(crate) row: usize,
}

/// The PnP device-action worker as the batches' owner holds it, read once per drive. While
/// it is held, every batch drive returns `AwaitingCompletion` with no effect and the root
/// admits no AddDevice: a new batch is published undriven, as NT queues the action.
#[derive(Clone, Copy)]
pub(crate) struct PnpDeviceActions {
    held: bool,
}

impl PnpDeviceActions {
    pub(crate) fn of(pnp_freeze: &Option<HungAddDevice>) -> Self {
        Self { held: pnp_freeze.is_some() }
    }

    pub(crate) fn held(self) -> bool {
        self.held
    }
}

pub(crate) struct OwnedHostedPnpStartBatch {
    spec: DriverServiceLaunchSpec,
    options: HostedPnpStartOptions,
    coordinator: nt_driver_start::DriverStartBatch,
    report: HostedPnpStartReport,
    pending_device_id: u64,
    pending_add_device: Option<PendingHostedAddDevice>,
    pending_upper_filter: Option<PendingHostedUpperFilter>,
    pending_upper_filter_load: Option<PendingHostedUpperFilterLoad>,
    /// An AddDevice whose effect is uncertain. Its devnode has failed; the parked parent, its
    /// Reply, banks and resource plan stay here for the life of the batch row (#420).
    fenced_add_device: Option<FencedHostedAddDevice>,
    /// The parked AddDevice's CONNECT is quarantined for good (#382 S4f): the parent stays in
    /// `pending_add_device` or `pending_upper_filter` with its Reply, and nothing resumes it.
    connect_hung: Option<driver_launch::QuarantinedConnect>,
    pending_filter_admission: Option<PendingHostedFilterAdmission>,
    pending_filter: Option<PendingHostedPnpFilter>,
    pending_grant_admission: Option<PendingHostedGrantAdmission>,
    pending_relations: Option<driver_launch::HostedPnpRelationRefresh>,
    pending_video_publication: Option<(
        usize,
        DeferredVideoOwner<driver_launch::HostedVideoPublicationIdentity>,
        bool,
    )>,
    /// Bus children that may only start on a PDO their parent bus reported: an earlier
    /// enumerator must supply it, or admission already deferred the devnode to its relation.
    required_bus_pdos: Vec<usize>,
    single_start_evidence: SingleStartEvidence,
}

pub(crate) enum SingleStartEvidence {
    Consumed,
    NotDispatched,
    Dispatched {
        irp_id: u64,
    },
    Lifecycle {
        receipt: nt_pnp_manager::StartDeviceLifecycleReceipt,
    },
    OwnershipLost {
        irp_id: u64,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    },
}

struct PendingHostedPnpFilter {
    devnode_index: usize,
    device_id: u64,
    irp_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    ownership_lost: Option<nt_status::NtStatus>,
}

struct PendingHostedFilterAdmission {
    devnode_index: usize,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
}

/// Function AddDevice has returned, but a registry-selected upper filter's DriverEntry still
/// owns a native turn. Keep the exact resource lease, ordered policy and Ready cursor in this
/// batch until that load has truly settled; no AddDevice or filter callback is replayed.
struct PendingHostedUpperFilterLoad {
    devnode_index: usize,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    filters: UpperFilterLoad,
}

/// The ordered filter policy a devnode was resolved against, and its loaded drivers.
type LoadedUpperFilters = (Option<nt_config_client::UpperFilterLaunchPlanSnapshot>, Vec<u64>);

/// What a batch keeps between its function AddDevice and the first filter's.
enum UpperFilterLoad {
    Loading(UpperFilterDriverResolution),
    /// Every DriverEntry returned. The filters' AddDevice waits for a flat root turn on which
    /// no filter is inside an earlier call (#1314).
    Loaded(LoadedUpperFilters),
}

impl UpperFilterLoad {
    /// A load that returned the wrong operation kind keeps its evidence and never continues.
    fn fenced(&self) -> bool {
        matches!(self, Self::Loading(resolution) if resolution.fenced_result.is_some())
    }

    fn readiness(&self) -> nt_driver_start::AddDeviceReadiness {
        match self {
            Self::Loading(_) => nt_driver_start::AddDeviceReadiness::NotReady,
            Self::Loaded((_, drivers)) => nt_driver_start::AddDeviceReadiness::for_loaded_filters(
                driver_launch::upper_filter_busy(drivers)),
        }
    }
}

/// A no-entry refusal of the parked AddDevice's child, kept with its observation while the
/// batch waits on that lane-idle epoch, so the root offers it on every drive (#758).
pub(crate) type RetainedAddDeviceRefusal =
    nt_driver_start::RetainedRefusal<crate::service_sec_image::NestedChildStep>;

/// Durable storage for the one refusal a pending AddDevice can keep, reserved before
/// AddDevice is entered (#758). Keeping a refusal later only writes into it, so it cannot
/// fail. Boxed: the batch moves through large root frames by value.
struct AddDeviceRefusalSlot(alloc::boxed::Box<Option<RetainedAddDeviceRefusal>>);

impl AddDeviceRefusalSlot {
    fn reserve() -> Result<Self, nt_status::NtStatus> {
        let _durable = crate::allocator::enter_durable();
        let layout = core::alloc::Layout::new::<Option<RetainedAddDeviceRefusal>>();
        // Stable Rust has no fallible Box constructor: allocate, initialize, then hand to Box.
        let pointer = unsafe { alloc::alloc::alloc(layout) }
            .cast::<Option<RetainedAddDeviceRefusal>>();
        if pointer.is_null() {
            return Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES);
        }
        unsafe {
            pointer.write(None);
            Ok(Self(alloc::boxed::Box::from_raw(pointer)))
        }
    }
}

/// The batch retains the move-only resource lease and native AddDevice transaction while the
/// root runs one child outside every provider stack. The Ready cursor is not advanced yet.
struct PendingHostedAddDevice {
    devnode_index: usize,
    resource_plan: PreparedHostedResourcePlan,
    continuation: driver_launch::HostedAddDeviceContinuation,
    child_step_recorded: bool,
    blocked: bool,
    quarantined_child_step: Option<crate::service_sec_image::NestedChildStep>,
    child_wait: nt_driver_start::AddDeviceChildWait,
    refusal: AddDeviceRefusalSlot,
}

/// The function FDO has returned, but its ordered class filter still owns an entered
/// AddDevice claim. Keep the same resource plan and Ready cursor until that exact callback
/// and every selected child have settled at the flat root.
struct PendingHostedUpperFilter {
    devnode_index: usize,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    continuation: driver_launch::UpperFilterAttachContinuation,
    child_step_recorded: bool,
    blocked: bool,
    quarantined_child_step: Option<crate::service_sec_image::NestedChildStep>,
    child_wait: nt_driver_start::AddDeviceChildWait,
    refusal: AddDeviceRefusalSlot,
}

/// Held, never released or resumed: the parent's AddDevice may still be running.
enum FencedHostedAddDevice {
    Function(#[allow(dead_code)] PendingHostedAddDevice),
    UpperFilter(#[allow(dead_code)] PendingHostedUpperFilter),
}

pub(crate) enum AddDeviceStepDeposit {
    Recorded,
    Quarantined,
}

/// FILTER is terminal, but the accepted controller is not yet available for a physical grant.
/// Keep the same FDO and checked requirements until the controller owner admits START.
struct PendingHostedGrantAdmission {
    devnode_index: usize,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    filtered_requirements: Vec<u8>,
    blocked_status: Option<nt_status::NtStatus>,
}

impl OwnedHostedPnpStartBatch {
    pub(crate) fn new(
        dc: &driver_launch::DriverComponent,
        spec: DriverServiceLaunchSpec,
        options: HostedPnpStartOptions,
    ) -> Self {
        Self::new_for_driver(
            dc.driver_id,
            (dc.verdict & V_ENTERED) != 0
                && (dc.add_device != 0
                    || driver_launch::hosted_driver_video_port_initialized(dc.driver_id)),
            spec,
            options,
        )
    }

    pub(crate) fn new_for_driver(
        driver_id: u64,
        driver_ready_for_pnp: bool,
        spec: DriverServiceLaunchSpec,
        options: HostedPnpStartOptions,
    ) -> Self {
        let report = HostedPnpStartReport {
            driver_ready_for_pnp,
            ..HostedPnpStartReport::default()
        };
        let coordinator = nt_driver_start::DriverStartBatch::new(driver_id, spec.devnodes.len());
        Self {
            spec,
            options,
            coordinator,
            report,
            pending_device_id: 0,
            pending_add_device: None,
            pending_upper_filter: None,
            pending_upper_filter_load: None,
            fenced_add_device: None,
            connect_hung: None,
            pending_filter_admission: None,
            pending_filter: None,
            pending_grant_admission: None,
            pending_relations: None,
            pending_video_publication: None,
            required_bus_pdos: Vec::new(),
            single_start_evidence: SingleStartEvidence::NotDispatched,
        }
    }

    /// An earlier registry-selected enumerator is still starting. Its relation, rather than this
    /// batch's registry instance string, must supply the exact child PDO before dispatch.
    pub(crate) fn require_bootstrap_bus_pdos(&mut self, devnodes: Vec<usize>) {
        assert!(self.coordinator.phase() == nt_driver_start::BatchPhase::Ready);
        assert!(devnodes.iter().all(|index| *index < self.spec.devnodes.len()));
        self.required_bus_pdos = devnodes;
    }

    pub(crate) fn service_name(&self) -> &str {
        &self.spec.service_name
    }

    pub(crate) fn wait_stage(&self) -> HostedPnpWaitStage {
        if self.fenced_add_device.is_some() {
            HostedPnpWaitStage::AddDeviceFailed
        } else if self.connect_hung.is_some() {
            HostedPnpWaitStage::AddDeviceConnectHung
        } else if self.pending_relations.is_some() {
            HostedPnpWaitStage::Relations
        } else if self.pending_upper_filter_load.is_some() {
            HostedPnpWaitStage::FilterAdmission
        } else if self.pending_add_device.is_some() || self.pending_upper_filter.is_some() {
            HostedPnpWaitStage::AddDevice
        } else if self.pending_filter_admission.is_some() {
            HostedPnpWaitStage::FilterAdmission
        } else if self.pending_grant_admission.is_some() {
            HostedPnpWaitStage::GrantAdmission
        } else if self.pending_filter.is_some() {
            HostedPnpWaitStage::FilterCompletion
        } else if matches!(self.coordinator.phase(), nt_driver_start::BatchPhase::Awaiting { .. }) {
            HostedPnpWaitStage::StartCompletion
        } else {
            HostedPnpWaitStage::DevnodeAdmission
        }
    }

    /// A predecessor lost exact ownership before this batch entered native AddDevice/START.
    pub(crate) fn fail_unentered_bootstrap_barrier(
        &mut self,
        status: nt_status::NtStatus,
    ) -> OwnedHostedPnpStartProgress {
        assert!(self.coordinator.phase() == nt_driver_start::BatchPhase::Ready);
        self.coordinator.stop().expect("unentered boot START could not stop");
        if self.report.first_error == 0 {
            self.report.first_error = status.raw() as u32;
        }
        OwnedHostedPnpStartProgress::Complete(Err(HostedPnpStartBatchFailure {
            status,
            teardown_blocked: false,
        }))
    }

    pub(crate) fn driver_object_path(&self) -> &str {
        &self.spec.driver_object_path
    }

    pub(crate) unsafe fn owns_current_bus_child(
        &self,
        instance_id: &str,
        child_pdo: u64,
    ) -> bool {
        self.spec.devnodes.iter().enumerate().any(|(index, devnode)| {
            devnode.instance_id.eq_ignore_ascii_case(instance_id)
                && driver_launch::hosted_bus_reported_device_id(instance_id) == Some(child_pdo)
                && [
                    self.pending_upper_filter_load.as_ref().map(|pending|
                        (pending.devnode_index, pending.device_id)),
                    self.pending_filter.as_ref().map(|pending| (pending.devnode_index, pending.device_id)),
                    self.pending_filter_admission.as_ref().map(|pending| (pending.devnode_index, pending.device_id)),
                    self.pending_grant_admission.as_ref().map(|pending| (pending.devnode_index, pending.device_id)),
                ].into_iter().flatten().all(|(pending_index, device_id)| {
                    pending_index != index
                        || driver_launch::hosted_function_device_id_for_instance(
                            instance_id,
                            self.coordinator.driver_id(),
                        ) == Ok(device_id)
                })
        })
    }

    pub(crate) fn report(&self) -> HostedPnpStartReport {
        self.report
    }

    /// The live StartDevice path owns exactly one devnode. Keep its canonical START receipt across
    /// any later initial-BusRelations wait so the outer syscall can join to the retired IRP.
    pub(crate) fn take_single_start_evidence(&mut self) -> Option<SingleStartEvidence> {
        let evidence_admissible = match &self.single_start_evidence {
            SingleStartEvidence::Consumed => false,
            SingleStartEvidence::NotDispatched => true,
            SingleStartEvidence::Dispatched { irp_id } => *irp_id != 0,
            SingleStartEvidence::Lifecycle { receipt } =>
                receipt.dispatch().canonical_irp_id != 0,
            SingleStartEvidence::OwnershipLost { irp_id, receipt } =>
                *irp_id != 0 && receipt.as_ref().is_none_or(|receipt|
                    receipt.dispatch().canonical_irp_id == *irp_id),
        };
        if self.spec.devnodes.len() == 1
            && evidence_admissible
        {
            let evidence = core::mem::replace(
                &mut self.single_start_evidence,
                SingleStartEvidence::Consumed,
            );
            Some(evidence)
        } else {
            None
        }
    }

    fn retain_start_receipt(&mut self, receipt: nt_pnp_manager::StartDeviceLifecycleReceipt) {
        if self.spec.devnodes.len() == 1 {
            assert!(unsafe {
                driver_launch::hosted_pnp_start_receipt_matches_instance(
                    &receipt,
                    &self.spec.devnodes[0].instance_id,
                )
            });
            assert!(
                matches!(
                    self.single_start_evidence,
                    SingleStartEvidence::NotDispatched | SingleStartEvidence::Dispatched { .. }
                ),
                "single-devnode START batch produced duplicate lifecycle evidence"
            );
            self.single_start_evidence = SingleStartEvidence::Lifecycle { receipt };
        }
    }

    unsafe fn retire_reserved_critical_start(
        &self,
        devnode_index: usize,
        status: nt_status::NtStatus,
        receipt: &nt_pnp_manager::StartDeviceLifecycleReceipt,
    ) {
        if self.options.trace != HostedPnpStartTrace::ConfigPnp {
            return;
        }
        let instance_id = &self.spec.devnodes[devnode_index].instance_id;
        driver_launch::retire_hosted_critical_child_from_config_start(
            instance_id,
            self.coordinator.driver_id(),
            status,
            receipt,
        )
        .expect("exact config START terminal could not retire its reserved critical child");
    }

    fn retain_start_dispatch(&mut self, irp_id: u64) {
        if self.spec.devnodes.len() == 1 {
            assert_ne!(irp_id, 0);
            assert!(matches!(
                self.single_start_evidence,
                SingleStartEvidence::NotDispatched
            ));
            self.single_start_evidence = SingleStartEvidence::Dispatched { irp_id };
        }
    }

    fn retain_start_ownership_lost(
        &mut self,
        irp_id: u64,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    ) {
        if self.spec.devnodes.len() == 1 {
            assert_ne!(irp_id, 0);
            if let Some(receipt) = receipt.as_ref() {
                assert_eq!(receipt.dispatch().canonical_irp_id, irp_id);
                assert!(unsafe {
                    driver_launch::hosted_pnp_start_receipt_matches_instance(
                        receipt,
                        &self.spec.devnodes[0].instance_id,
                    )
                });
            }
            assert!(matches!(
                self.single_start_evidence,
                SingleStartEvidence::NotDispatched | SingleStartEvidence::Dispatched { .. }
            ));
            self.single_start_evidence = SingleStartEvidence::OwnershipLost { irp_id, receipt };
        }
    }

    pub(crate) fn needs_completion_redrive(&self) -> bool {
        self.pending_add_device.is_some()
            || self.pending_upper_filter.is_some()
            || self.pending_upper_filter_load.as_ref()
                .is_some_and(|pending| !pending.filters.fenced())
            || self.pending_filter_admission.is_some()
            || self.pending_grant_admission.as_ref().is_some_and(|pending| pending.blocked_status.is_none())
            || self.pending_filter
            .as_ref()
            .is_some_and(|pending| pending.ownership_lost.is_none())
            || self.pending_relations.is_some()
            || self.pending_video_publication.is_some()
            || matches!(
                self.coordinator.phase(),
                nt_driver_start::BatchPhase::Ready | nt_driver_start::BatchPhase::Awaiting { .. }
            )
    }

    /// The root selects a child only for the exact suspended AddDevice at the Ready cursor.
    pub(crate) fn needs_add_device_child_step(&self) -> bool {
        matches!(self.root_add_device_disposition(),
            Some(nt_driver_start::ParkedAddDeviceDisposition::RunChild))
    }

    /// Observe one exact retained parent. The low census bits retain their earlier meaning;
    /// bit 7 is its own physical wake, 8 a CONNECT child, 9 the upper-filter owner and 10 a
    /// CONNECT whose every pump is quarantined and 11 a provider owed scheduler service.
    pub(crate) fn root_add_device_observation(&self)
        -> Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>
    {
        use nt_driver_start::{parked_add_device_disposition, ParkedAddDeviceReadiness};
        let cursor = self.coordinator.next_devnode();
        let (facts, at_cursor, upper) =
            if let Some(pending) = self.pending_upper_filter.as_ref() {
                let connect = pending.continuation.connect_occupancy();
                (ParkedAddDeviceReadiness {
                    blocked: pending.blocked,
                    quarantined: pending.quarantined_child_step.is_some(),
                    child_ready: pending.continuation.child_work_ready(),
                    child_recorded: pending.child_step_recorded,
                    retry_parent: pending.continuation.retry_without_new_child(),
                    awaiting_own_wake: pending.continuation.awaiting_own_wake(),
                    awaits_root_scheduler_service: pending.continuation.awaits_root_scheduler_service(),
                    awaiting_connect: connect != driver_launch::ConnectOccupancy::Vacant,
                    connect_hung: matches!(connect, driver_launch::ConnectOccupancy::Quarantined(_)),
                }, pending.devnode_index == cursor, true)
            } else {
                let pending = self.pending_add_device.as_ref()?;
                let connect = pending.continuation.connect_occupancy();
                (ParkedAddDeviceReadiness {
                    blocked: pending.blocked,
                    quarantined: pending.quarantined_child_step.is_some(),
                    child_ready: pending.continuation.child_work_ready(),
                    child_recorded: pending.child_step_recorded,
                    retry_parent: pending.continuation.retry_without_new_child(),
                    awaiting_own_wake: pending.continuation.awaiting_own_wake(),
                    awaits_root_scheduler_service: pending.continuation.awaits_root_scheduler_service(),
                    awaiting_connect: connect != driver_launch::ConnectOccupancy::Vacant,
                    connect_hung: matches!(connect, driver_launch::ConnectOccupancy::Quarantined(_)),
                }, pending.devnode_index == cursor, false)
            };
        let bits = 1 | (u64::from(facts.blocked) << 1)
            | (u64::from(facts.child_recorded) << 2)
            | (u64::from(facts.quarantined) << 3)
            | (u64::from(facts.child_ready) << 4)
            | (u64::from(facts.retry_parent) << 5)
            | (u64::from(at_cursor) << 6)
            | (u64::from(facts.awaiting_own_wake) << 7)
            | (u64::from(facts.awaiting_connect) << 8)
            | (u64::from(upper) << 9)
            | (u64::from(facts.connect_hung) << 10)
            | (u64::from(facts.awaits_root_scheduler_service) << 11);
        let disposition = if at_cursor {
            parked_add_device_disposition(ParkedAddDeviceReadiness {
                child_ready: !facts.child_recorded && facts.child_ready,
                ..facts
            })
        } else {
            nt_driver_start::ParkedAddDeviceDisposition::Uncertain
        };
        Some((disposition, bits))
    }

    pub(crate) fn root_add_device_disposition(&self)
        -> Option<nt_driver_start::ParkedAddDeviceDisposition>
    {
        self.root_add_device_observation().map(|observation| observation.0)
    }

    /// What the root does for the parked AddDevice's ready child at lane-idle `epoch` (#420).
    pub(crate) fn add_device_child_action(&self, epoch: u64) -> nt_driver_start::AddDeviceChildAction {
        self.pending_upper_filter.as_ref().map(|pending| pending.child_wait)
            .or_else(|| self.pending_add_device.as_ref().map(|pending| pending.child_wait))
            .map_or(nt_driver_start::AddDeviceChildAction::RunChild, |wait| wait.action(epoch))
    }

    /// The parked AddDevice's child step sampled `epoch` and no lane admitted it. Nothing
    /// entered, so the parent stays parked unchanged and the child reruns once a lane goes idle.
    pub(crate) fn observe_add_device_child_refused(&mut self, epoch: u64) {
        let (wait, refusal) =
            match (self.pending_upper_filter.as_mut(), self.pending_add_device.as_mut()) {
                (Some(pending), _) => (&mut pending.child_wait, &mut pending.refusal),
                (None, Some(pending)) => (&mut pending.child_wait, &mut pending.refusal),
                (None, None) => return,
            };
        wait.observe(true, epoch);
        // An earlier epoch's refusal certifies nothing once its child has rerun.
        *refusal.0 = None;
    }

    /// Keep this epoch's no-entry refusal while the child waits for its lane (#758). A refusal
    /// from another epoch, or with one already kept, is handed back: it certifies nothing here.
    pub(crate) fn retain_add_device_refusal(
        &mut self, refused: RetainedAddDeviceRefusal,
    ) -> Result<(), RetainedAddDeviceRefusal> {
        let (wait, refusal) =
            match (self.pending_upper_filter.as_mut(), self.pending_add_device.as_mut()) {
                (Some(pending), _) => (&pending.child_wait, &mut pending.refusal),
                (None, Some(pending)) => (&pending.child_wait, &mut pending.refusal),
                (None, None) => return Err(refused),
            };
        if refusal.0.is_some()
            || wait.action(refused.epoch()) != nt_driver_start::AddDeviceChildAction::AwaitLaneIdle
        {
            return Err(refused);
        }
        *refusal.0 = Some(refused);
        Ok(())
    }

    /// The kept refusal, for the root to offer to the current START candidates (#758).
    pub(crate) fn take_add_device_refusal(&mut self) -> Option<RetainedAddDeviceRefusal> {
        match (self.pending_upper_filter.as_mut(), self.pending_add_device.as_mut()) {
            (Some(pending), _) => pending.refusal.0.take(),
            (None, Some(pending)) => pending.refusal.0.take(),
            (None, None) => None,
        }
    }

    /// The parked AddDevice waits on a CONNECT that will never return (#382 S4f). Record the
    /// hang: the parent stays parked with its Reply, banks and resource plan, and its devnode is
    /// not failed. Returns the hung devnode and the CONNECT it waits on, which the batches'
    /// owner records as its `pnp_freeze`: from there every PnP device action stops, as a hung
    /// NT AddDevice holds the one device-action worker.
    pub(crate) fn hang_add_device_on_quarantined_connect(
        &mut self,
    ) -> Option<(&str, driver_launch::QuarantinedConnect)> {
        if self.fenced_add_device.is_some() || self.connect_hung.is_some()
            || !matches!(self.root_add_device_disposition(),
                Some(nt_driver_start::ParkedAddDeviceDisposition::AwaitQuarantinedConnect))
        {
            return None;
        }
        let (devnode_index, occupancy) = match (&self.pending_upper_filter, &self.pending_add_device) {
            (Some(pending), _) => (pending.devnode_index, pending.continuation.connect_occupancy()),
            (None, Some(pending)) => (pending.devnode_index, pending.continuation.connect_occupancy()),
            (None, None) => return None,
        };
        let driver_launch::ConnectOccupancy::Quarantined(connect) = occupancy else { return None };
        self.connect_hung = Some(connect);
        Some((&self.spec.devnodes[devnode_index].instance_id, connect))
    }

    /// The parked AddDevice has neither a child to run nor a retry: its effect is uncertain.
    /// Fail its devnode as NT fails an AddDevice (`CM_PROB_FAILED_ADD`), and fence the parent
    /// with its Reply, banks and resource plan in this batch; nothing is released, resumed or
    /// replayed, and no later devnode of this driver enters. Returns the failed devnode.
    pub(crate) fn fail_uncertain_add_device(&mut self) -> Option<&str> {
        if self.fenced_add_device.is_some() || !matches!(self.root_add_device_disposition(),
            Some(nt_driver_start::ParkedAddDeviceDisposition::Uncertain)) {
            return None;
        }
        let failure = nt_driver_start::UNCERTAIN_ADD_DEVICE;
        let devnode_index = self.pending_add_device.as_ref().map(|pending| pending.devnode_index)
            .or_else(|| self.pending_upper_filter.as_ref().map(|pending| pending.devnode_index))?;
        if devnode_index != self.coordinator.next_devnode()
            || self.coordinator.fail_entered_add_device(failure.status).is_err()
        {
            return None;
        }
        self.fenced_add_device = Some(match self.pending_upper_filter.take() {
            Some(pending) => FencedHostedAddDevice::UpperFilter(pending),
            None => FencedHostedAddDevice::Function(
                self.pending_add_device.take().expect("inspected AddDevice owner")),
        });
        let status = nt_status::NtStatus(failure.status as i32);
        record_start_indeterminate(&mut self.report, status, false);
        let instance_id = &self.spec.devnodes[devnode_index].instance_id;
        print_add_device_failure(self.options.trace, &self.spec.service_name, instance_id, status);
        Some(instance_id)
    }

    /// A child may have entered before this deposit. A refusal stays in this batch and fences
    /// re-selection; the root retains the returned certificate only if the exact batch vanished.
    pub(crate) fn record_add_device_child_step(
        &mut self,
        step: crate::service_sec_image::NestedChildStep,
    ) -> Result<AddDeviceStepDeposit, crate::service_sec_image::NestedChildStep> {
        if self.pending_upper_filter.is_some() {
            return self.record_upper_filter_child_step(step);
        }
        let Some(pending) = self.pending_add_device.as_mut() else { return Err(step) };
        if pending.quarantined_child_step.is_some() { return Err(step); }
        if pending.blocked || pending.child_step_recorded
            || pending.devnode_index != self.coordinator.next_devnode()
        {
            pending.blocked = true;
            pending.quarantined_child_step = Some(step);
            return Ok(AddDeviceStepDeposit::Quarantined);
        }
        match pending.continuation.record_child_step(step) {
            Ok(()) => {
                pending.child_step_recorded = true;
                Ok(AddDeviceStepDeposit::Recorded)
            }
            Err(step) => {
                pending.blocked = true;
                pending.quarantined_child_step = Some(step);
                Ok(AddDeviceStepDeposit::Quarantined)
            }
        }
    }

    fn record_upper_filter_child_step(
        &mut self,
        step: crate::service_sec_image::NestedChildStep,
    ) -> Result<AddDeviceStepDeposit, crate::service_sec_image::NestedChildStep> {
        let Some(pending) = self.pending_upper_filter.as_mut() else { return Err(step) };
        if pending.quarantined_child_step.is_some() { return Err(step); }
        if pending.blocked || pending.child_step_recorded
            || pending.devnode_index != self.coordinator.next_devnode()
        {
            pending.blocked = true;
            pending.quarantined_child_step = Some(step);
            return Ok(AddDeviceStepDeposit::Quarantined);
        }
        match pending.continuation.record_child_step(step) {
            Ok(()) => {
                pending.child_step_recorded = true;
                Ok(AddDeviceStepDeposit::Recorded)
            }
            Err(step) => {
                pending.blocked = true;
                pending.quarantined_child_step = Some(step);
                Ok(AddDeviceStepDeposit::Quarantined)
            }
        }
    }

    pub(crate) unsafe fn drive(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpStartProgress {
        self.drive_inner(actions, true, false)
    }

    /// Resume after the caller has pumped the shared hosted-I/O completion plane once.
    /// Walking several pending batches must not repump that global plane once per row.
    pub(crate) unsafe fn drive_after_completion_pump(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpStartProgress {
        self.drive_inner(actions, false, false)
    }

    /// Only the flat root phase can enter a new native AddDevice parent. Ordinary completion
    /// redrives may reach Ready, but leave its physical Reply and resource plan unentered.
    pub(crate) unsafe fn drive_flat_root_add_device(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpStartProgress {
        self.drive_inner(actions, false, true)
    }

    /// What this batch offers the flat root AddDevice phase. A devnode that needs its bus
    /// driver's PDO cannot enter AddDevice before that bus reports it, so driving this row
    /// could only return `BusRelationPending` again.
    pub(crate) fn flat_root_add_device_readiness(&self) -> nt_driver_start::AddDeviceReadiness {
        // The loaded filter may enter its own AddDevice only on the flat root turn. A pending
        // DriverEntry remains with this batch until it settles and offers no admission.
        if let Some(pending) = self.pending_upper_filter_load.as_ref()
            .filter(|pending| pending.devnode_index == self.coordinator.next_devnode()) {
            return pending.filters.readiness();
        }
        if self.wait_stage() != HostedPnpWaitStage::DevnodeAdmission {
            return nt_driver_start::AddDeviceReadiness::NotReady;
        }
        self.next_admissible_devnode()
            .map_or(nt_driver_start::AddDeviceReadiness::NotReady, |(_, readiness)| readiness)
    }

    /// The devnode the next flat root turn enters. The registry keeps devnodes of hardware that
    /// is gone, so one no bus reports is passed over rather than holding back its siblings.
    fn next_admissible_devnode(&self) -> Option<(usize, nt_driver_start::AddDeviceReadiness)> {
        self.coordinator.next_admissible(|devnode_index| {
            nt_driver_start::AddDeviceReadiness::for_unentered_devnode(
                self.requires_accepted_bus_pdo(devnode_index),
                driver_launch::hosted_bus_reported_device_id(
                    &self.spec.devnodes[devnode_index].instance_id,
                ).is_some(),
            )
        })
    }

    fn requires_accepted_bus_pdo(&self, devnode_index: usize) -> bool {
        self.required_bus_pdos.contains(&devnode_index)
    }

    /// Service and next unentered devnode instance, for selection evidence.
    pub(crate) fn next_devnode_identity(&self) -> (&str, Option<&str>) {
        let next = self.next_admissible_devnode()
            .map_or(self.coordinator.next_devnode(), |(devnode_index, _)| devnode_index);
        let devnode = self.spec.devnodes.get(next);
        (&self.spec.service_name, devnode.map(|devnode| devnode.instance_id.as_str()))
    }

    unsafe fn schedule_initial_bus_relations(
        &mut self,
        devnode_index: usize,
        device_id: u64,
    ) -> OwnedHostedPnpStartProgress {
        assert_ne!(device_id, 0, "successful START lost its canonical device");
        if hosted_video_route_candidate(device_id) {
            let identity = driver_launch::hosted_video_publication_identity(device_id)
                .expect("video candidate lost its registered device binding");
            if crate::boot_storage_dma_handoff::native_storage_cutover_phase().admit_video_create() {
                let instance_id = &self.spec.devnodes[devnode_index].instance_id;
                if try_publish_hosted_video_route(
                    device_id, &self.spec.service_name, instance_id, &mut self.report,
                ).is_waiting() {
                    assert!(self.pending_video_publication.is_none());
                    self.pending_video_publication = Some((
                        devnode_index, DeferredVideoOwner::new(identity), true,
                    ));
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
            } else {
                assert!(self.pending_video_publication.is_none());
                self.pending_video_publication = Some((
                    devnode_index, DeferredVideoOwner::new(identity), false,
                ));
            }
        }
        self.enqueue_initial_bus_relations(device_id)
    }

    unsafe fn enqueue_initial_bus_relations(
        &mut self,
        device_id: u64,
    ) -> OwnedHostedPnpStartProgress {
        match driver_launch::enqueue_hosted_initial_bus_relations(device_id) {
            Ok(refresh) => {
                self.pending_relations = Some(refresh);
                OwnedHostedPnpStartProgress::AwaitingCompletion
            }
            Err(status) => OwnedHostedPnpStartProgress::Complete(Err(HostedPnpStartBatchFailure {
                status,
                teardown_blocked: true,
            })),
        }
    }

    unsafe fn apply_devnode_progress(
        &mut self,
        devnode_index: usize,
        progress: HostedPnpDevnodeProgress,
    ) -> Option<OwnedHostedPnpStartProgress> {
        match progress {
            HostedPnpDevnodeProgress::AddDevicePending {
                resource_plan, continuation, blocked, refusal,
            } => {
                assert!(self.pending_add_device.is_none());
                assert!(self.pending_upper_filter.is_none());
                self.pending_add_device = Some(PendingHostedAddDevice {
                    devnode_index, resource_plan, continuation,
                    child_step_recorded: false, blocked,
                    quarantined_child_step: None,
                    child_wait: nt_driver_start::AddDeviceChildWait::new(),
                    refusal,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::UpperFilterPending {
                device_id, resource_plan, continuation, blocked, refusal,
            } => {
                assert!(self.pending_add_device.is_none());
                assert!(self.pending_upper_filter.is_none());
                self.pending_upper_filter = Some(PendingHostedUpperFilter {
                    devnode_index, device_id, resource_plan, continuation,
                    child_step_recorded: false, blocked,
                    quarantined_child_step: None,
                    child_wait: nt_driver_start::AddDeviceChildWait::new(),
                    refusal,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::UpperFilterLoadPending {
                device_id, resource_plan, filters,
            } => {
                assert!(self.pending_upper_filter_load.is_none());
                self.pending_upper_filter_load = Some(PendingHostedUpperFilterLoad {
                    devnode_index, device_id, resource_plan, filters,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::BusRelationPending { require_accepted_bus_pdo } => {
                if require_accepted_bus_pdo && !self.requires_accepted_bus_pdo(devnode_index) {
                    self.required_bus_pdos.push(devnode_index);
                }
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::ResourceAdmissionPending => {
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::FilterAdmissionPending { device_id, resource_plan } => {
                assert!(self.pending_filter_admission.is_none());
                self.pending_filter_admission = Some(PendingHostedFilterAdmission {
                    devnode_index,
                    device_id,
                    resource_plan,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::GrantAdmissionPending {
                device_id, resource_plan, filtered_requirements,
            } => {
                assert!(self.pending_grant_admission.is_none());
                self.pending_grant_admission = Some(PendingHostedGrantAdmission {
                    devnode_index,
                    device_id,
                    resource_plan,
                    filtered_requirements,
                    blocked_status: None,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::GrantAdmissionBlocked {
                device_id, resource_plan, filtered_requirements, status,
            } => {
                assert!(self.pending_grant_admission.is_none());
                self.pending_grant_admission = Some(PendingHostedGrantAdmission {
                    devnode_index,
                    device_id,
                    resource_plan,
                    filtered_requirements,
                    blocked_status: Some(status),
                });
                return Some(OwnedHostedPnpStartProgress::OwnershipLost(
                    HostedPnpStartBatchFailure { status, teardown_blocked: true },
                ));
            }
            HostedPnpDevnodeProgress::FilterPending {
                device_id,
                irp_id,
                resource_plan,
            } => {
                assert!(self.pending_filter.is_none());
                self.pending_filter = Some(PendingHostedPnpFilter {
                    devnode_index,
                    device_id,
                    irp_id,
                    resource_plan,
                    ownership_lost: None,
                });
                return Some(OwnedHostedPnpStartProgress::AwaitingCompletion);
            }
            HostedPnpDevnodeProgress::FilterOwnershipLost {
                device_id,
                irp_id,
                resource_plan,
                transport_status,
            } => {
                assert!(self.pending_filter.is_none());
                self.pending_filter = Some(PendingHostedPnpFilter {
                    devnode_index,
                    device_id,
                    irp_id,
                    resource_plan,
                    ownership_lost: Some(transport_status),
                });
                return Some(OwnedHostedPnpStartProgress::OwnershipLost(
                    HostedPnpStartBatchFailure {
                        status: transport_status,
                        teardown_blocked: true,
                    },
                ));
            }
            _ => {}
        }

        let token = self
            .coordinator
            .begin_next()
            .expect("ready START batch rejected completed devnode preparation");
        assert_eq!(token.devnode_index(), devnode_index);
        match progress {
            HostedPnpDevnodeProgress::Terminal {
                device_id,
                status,
                receipt,
            } => {
                self.coordinator
                    .dispatch_terminal(token)
                    .expect("terminal START did not match dispatched devnode");
                if let Some(receipt) = receipt {
                    self.retire_reserved_critical_start(devnode_index, status, &receipt);
                    self.retain_start_receipt(receipt);
                }
                if !status.is_success() {
                    self.coordinator
                        .stop()
                        .expect("terminal START failure could not stop batch");
                } else {
                    return Some(self.schedule_initial_bus_relations(devnode_index, device_id));
                }
                None
            }
            HostedPnpDevnodeProgress::Pending {
                device_id, irp_id, ..
            } => {
                self.retain_start_dispatch(irp_id);
                self.coordinator
                    .dispatch_pending(token, irp_id)
                    .expect("pending START did not match dispatched devnode");
                self.pending_device_id = device_id;
                Some(OwnedHostedPnpStartProgress::AwaitingCompletion)
            }
            HostedPnpDevnodeProgress::OwnershipLost {
                irp_id,
                transport_status,
                receipt,
            } => {
                self.retain_start_ownership_lost(irp_id, receipt);
                self.coordinator
                    .dispatch_pending(token, irp_id)
                    .expect("lost START did not match dispatched devnode");
                self.coordinator
                    .lose_ownership(irp_id, transport_status.raw() as u32)
                    .expect("lost START ownership did not match exact IRP");
                Some(OwnedHostedPnpStartProgress::OwnershipLost(
                    HostedPnpStartBatchFailure {
                        status: transport_status,
                        teardown_blocked: true,
                    },
                ))
            }
            HostedPnpDevnodeProgress::AddDevicePending { .. }
            | HostedPnpDevnodeProgress::UpperFilterPending { .. }
            | HostedPnpDevnodeProgress::UpperFilterLoadPending { .. }
            | HostedPnpDevnodeProgress::BusRelationPending { .. }
            | HostedPnpDevnodeProgress::FilterAdmissionPending { .. }
            | HostedPnpDevnodeProgress::FilterPending { .. }
            | HostedPnpDevnodeProgress::FilterOwnershipLost { .. }
            | HostedPnpDevnodeProgress::GrantAdmissionPending { .. }
            | HostedPnpDevnodeProgress::GrantAdmissionBlocked { .. }
            | HostedPnpDevnodeProgress::ResourceAdmissionPending => unreachable!(),
        }
    }

    unsafe fn drive_inner(&mut self, actions: PnpDeviceActions, pump_before_observe: bool,
        flat_root_add_device_permit: bool) -> OwnedHostedPnpStartProgress {
        // A START batch drive is root's work: any other executor stops here, before any effect.
        let root = crate::service_sec_image::require_root(b"start-batch-drive");
        let _active_drive = ActiveHostedStartBatchDrive::enter();
        // Only the flat-root AddDevice phase drives the parked turn owner's batch (#658).
        let _admission_drive =
            crate::service_sec_image::StartAdmissionDrive::enter(&root, flat_root_add_device_permit);
        let mut flat_root_add_device_permit = flat_root_add_device_permit;
        if actions.held() {
            return OwnedHostedPnpStartProgress::AwaitingCompletion;
        }
        if self.fenced_add_device.is_some() {
            return OwnedHostedPnpStartProgress::OwnershipLost(HostedPnpStartBatchFailure {
                status: nt_status::NtStatus(nt_driver_start::UNCERTAIN_ADD_DEVICE.status as i32),
                teardown_blocked: true,
            });
        }
        loop {
            if let Some(pending) = self.pending_add_device.as_ref() {
                // Only the selected flat root turn may consume this physical parent. An
                // ordinary timer, completion, or selected Receive child can update readiness,
                // but it cannot retire the exact row behind the root's retained ingress.
                if !flat_root_add_device_permit {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                // A CONNECT child can itself suspend. Its inner physical parent must settle
                // before this AddDevice parent resumes; neither path may replay AddDevice.
                if pending.blocked || pending.quarantined_child_step.is_some()
                    || pending.continuation.awaiting_own_wake()
                    || pending.continuation.connect_occupancy()
                        != driver_launch::ConnectOccupancy::Vacant
                    || !pending.child_step_recorded
                        && !pending.continuation.retry_without_new_child()
                {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                let pending = self.pending_add_device.take().expect("inspected AddDevice owner");
                flat_root_add_device_permit = false;
                let devnode_index = pending.devnode_index;
                assert_eq!(self.coordinator.next_devnode(), devnode_index);
                let progress = match pending.continuation.resume() {
                    driver_launch::HostedAddDeviceProgress::Completed(result) => {
                        let devnode = &self.spec.devnodes[devnode_index];
                        finish_add_device_for_devnode(result, pending.resource_plan, false,
                            &self.spec.service_name, &devnode.instance_id,
                            self.options, &mut self.report)
                    }
                    driver_launch::HostedAddDeviceProgress::ChildWorkYield(continuation) =>
                        HostedPnpDevnodeProgress::AddDevicePending {
                            resource_plan: pending.resource_plan,
                            continuation, blocked: false, refusal: pending.refusal,
                        },
                    driver_launch::HostedAddDeviceProgress::RetainedRefusal(continuation) => {
                        let blocked = !continuation.retry_without_new_child();
                        HostedPnpDevnodeProgress::AddDevicePending {
                            resource_plan: pending.resource_plan,
                            continuation, blocked, refusal: pending.refusal,
                        }
                    }
                };
                if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                    return outcome;
                }
                continue;
            }
            if let Some(pending) = self.pending_upper_filter.as_ref() {
                if !flat_root_add_device_permit {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                if pending.blocked || pending.quarantined_child_step.is_some()
                    || pending.continuation.awaiting_own_wake()
                    || pending.continuation.connect_occupancy()
                        != driver_launch::ConnectOccupancy::Vacant
                    || !pending.child_step_recorded
                        && !pending.continuation.retry_without_new_child()
                {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                let pending = self.pending_upper_filter.take()
                    .expect("inspected upper-filter AddDevice owner");
                flat_root_add_device_permit = false;
                let devnode_index = pending.devnode_index;
                assert_eq!(self.coordinator.next_devnode(), devnode_index);
                let progress = finish_upper_filter_progress(
                    pending.continuation.resume(), pending.device_id,
                    pending.resource_plan, pending.refusal, &self.spec.service_name,
                    &self.spec.devnodes[devnode_index].instance_id,
                    self.options, &mut self.report,
                );
                if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                    return outcome;
                }
                continue;
            }
            if let Some(pending) = self.pending_upper_filter_load.take() {
                let PendingHostedUpperFilterLoad {
                    devnode_index, device_id, resource_plan, filters,
                } = pending;
                assert_eq!(self.coordinator.next_devnode(), devnode_index);
                let instance_id = &self.spec.devnodes[devnode_index].instance_id;
                let resolution = match filters {
                    UpperFilterLoad::Loaded(filters) =>
                        UpperFilterDriverResolutionProgress::Done(Ok(filters)),
                    UpperFilterLoad::Loading(resolution) => resolution.drive(instance_id),
                };
                match resolution {
                    UpperFilterDriverResolutionProgress::Done(Ok(filters))
                        if !flat_root_add_device_permit => {
                        // Loading may finish on an ordinary completion turn. The filter's
                        // AddDevice still waits for the selected flat root device-action turn.
                        self.pending_upper_filter_load = Some(PendingHostedUpperFilterLoad {
                            devnode_index, device_id, resource_plan,
                            filters: UpperFilterLoad::Loaded(filters),
                        });
                        return OwnedHostedPnpStartProgress::AwaitingCompletion;
                    }
                    progress => {
                        flat_root_add_device_permit = false;
                        let progress = finish_upper_filter_driver_resolution(
                            progress, device_id, resource_plan,
                            &self.spec.service_name, instance_id, self.options, &mut self.report,
                        );
                        if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                            return outcome;
                        }
                        continue;
                    }
                }
            }
            if let Some(refresh) = self.pending_relations {
                if pump_before_observe {
                    let _ = driver_launch::pump_hosted_io_completions();
                }
                match driver_launch::hosted_pnp_relation_progress(refresh) {
                    driver_launch::HostedPnpRelationProgress::Current => {
                        self.pending_relations = None;
                    }
                    driver_launch::HostedPnpRelationProgress::Pending => {
                        return OwnedHostedPnpStartProgress::AwaitingCompletion;
                    }
                    driver_launch::HostedPnpRelationProgress::Blocked(status) => {
                        return OwnedHostedPnpStartProgress::Complete(Err(
                            HostedPnpStartBatchFailure {
                                status,
                                teardown_blocked: true,
                            },
                        ));
                    }
                }
                continue;
            }
            if let Some((devnode_index, owner, enqueue_relations_after_publish)) = self.pending_video_publication {
                let device_id = owner.identity().device_id;
                let retained_open = crate::video_device::video_publication_pending_for(device_id);
                if !crate::boot_storage_dma_handoff::native_storage_cutover_phase()
                    .admit_video_route_progress(retained_open)
                {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                if !retained_open && (!owner.matches_current(driver_launch::hosted_video_publication_identity(device_id))
                    || !driver_launch::hosted_video_publication_identity_is_live(owner.identity())) {
                    self.pending_video_publication = None;
                    remember_error(&mut self.report, nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                    if enqueue_relations_after_publish {
                        return self.enqueue_initial_bus_relations(device_id);
                    }
                    continue;
                }
                let instance_id = &self.spec.devnodes[devnode_index].instance_id;
                let progress = try_publish_hosted_video_route(
                    device_id, &self.spec.service_name, instance_id, &mut self.report,
                );
                if progress.is_waiting() {
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                self.pending_video_publication = None;
                if enqueue_relations_after_publish {
                    return self.enqueue_initial_bus_relations(device_id);
                }
                continue;
            }
            if let Some(pending) = self.pending_filter_admission.take() {
                if defer_unrelated_start_during_native_drain(false) {
                    self.pending_filter_admission = Some(pending);
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                let devnode_index = pending.devnode_index;
                let devnode = &self.spec.devnodes[devnode_index];
                let progress = filter_attached_devnode(
                    pending.device_id,
                    pending.resource_plan,
                    &self.spec.service_name,
                    &devnode.instance_id,
                    self.options,
                    &mut self.report,
                );
                if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                    return outcome;
                }
                continue;
            }
            if let Some(status) = self.pending_grant_admission.as_ref().and_then(|pending| pending.blocked_status) {
                return OwnedHostedPnpStartProgress::OwnershipLost(
                    HostedPnpStartBatchFailure { status, teardown_blocked: true },
                );
            }
            if let Some(pending) = self.pending_grant_admission.take() {
                let mut pending = pending;
                // Decided before the boot controller's irreversible handoff below.
                if start_waits_for_parked_turn()
                    || driver_launch::pnp_library_busy(pending.device_id)
                    || defer_unrelated_start_during_native_drain(
                        pending.resource_plan.is_boot_storage_controller(),
                    )
                {
                    self.pending_grant_admission = Some(pending);
                    return OwnedHostedPnpStartProgress::AwaitingCompletion;
                }
                if pending.resource_plan.is_boot_storage_controller() {
                    let Some(receipt) = driver_launch::current_boot_driver_preload_receipt() else {
                        pending.blocked_status = Some(nt_status::NtStatus::DEVICE_NOT_READY);
                        self.pending_grant_admission = Some(pending);
                        return OwnedHostedPnpStartProgress::OwnershipLost(
                            HostedPnpStartBatchFailure {
                                status: nt_status::NtStatus::DEVICE_NOT_READY,
                                teardown_blocked: true,
                            },
                        );
                    };
                    let lease = match pending.resource_plan.prepare_boot_storage_controller_window() {
                        Ok(Some(lease)) => lease,
                        Ok(None) => {
                            let status = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
                            pending.blocked_status = Some(status);
                            self.pending_grant_admission = Some(pending);
                            return OwnedHostedPnpStartProgress::OwnershipLost(
                                HostedPnpStartBatchFailure { status, teardown_blocked: true },
                            );
                        }
                        Err(status) => {
                            pending.blocked_status = Some(status);
                            self.pending_grant_admission = Some(pending);
                            return OwnedHostedPnpStartProgress::OwnershipLost(
                                HostedPnpStartBatchFailure { status, teardown_blocked: true },
                            );
                        }
                    };
                    match crate::boot_storage_dma_handoff::begin_native_start_after_preload(receipt, lease) {
                        Ok(crate::boot_storage_dma_handoff::NativeStartAdmission::Ready) => {}
                        Ok(crate::boot_storage_dma_handoff::NativeStartAdmission::WaitingForRelation)
                        | Ok(crate::boot_storage_dma_handoff::NativeStartAdmission::Draining) => {
                            self.pending_grant_admission = Some(pending);
                            return OwnedHostedPnpStartProgress::AwaitingCompletion;
                        }
                        Err(status) => {
                            pending.blocked_status = Some(status);
                            self.pending_grant_admission = Some(pending);
                            return OwnedHostedPnpStartProgress::OwnershipLost(
                                HostedPnpStartBatchFailure { status, teardown_blocked: true },
                            );
                        }
                    }
                }
                let devnode_index = pending.devnode_index;
                let devnode = &self.spec.devnodes[devnode_index];
                let progress = start_filtered_devnode(
                    pending.device_id,
                    pending.resource_plan,
                    pending.filtered_requirements,
                    &self.spec.service_name,
                    &devnode.instance_id,
                    self.options,
                    &mut self.report,
                );
                if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                    return outcome;
                }
                continue;
            }
            if let Some(pending) = self.pending_filter.as_ref() {
                if let Some(status) = pending.ownership_lost {
                    return OwnedHostedPnpStartProgress::OwnershipLost(
                        HostedPnpStartBatchFailure {
                            status,
                            teardown_blocked: true,
                        },
                    );
                }
                if pump_before_observe {
                    let _ = driver_launch::pump_hosted_io_completions();
                }
                let devnode_index = pending.devnode_index;
                let device_id = pending.device_id;
                let irp_id = pending.irp_id;
                let outcome = driver_launch::observe_hosted_filter_resource_requirements(irp_id);
                match outcome {
                    Ok(driver_launch::HostedFilterRequirementsOutcome::AdmissionPending) => {
                        panic!("entered FILTER IRP reverted to pre-dispatch admission");
                    }
                    Ok(driver_launch::HostedFilterRequirementsOutcome::Pending { .. }) => {
                        return OwnedHostedPnpStartProgress::AwaitingCompletion;
                    }
                    Ok(driver_launch::HostedFilterRequirementsOutcome::Indeterminate {
                        transport_status,
                        ..
                    })
                    | Err(transport_status) => {
                        self.pending_filter
                            .as_mut()
                            .expect("filter owner disappeared")
                            .ownership_lost = Some(transport_status);
                        return OwnedHostedPnpStartProgress::OwnershipLost(
                            HostedPnpStartBatchFailure {
                                status: transport_status,
                                teardown_blocked: true,
                            },
                        );
                    }
                    Ok(driver_launch::HostedFilterRequirementsOutcome::Failed(status)) => {
                        let pending = self
                            .pending_filter
                            .take()
                            .expect("filter owner disappeared");
                        let devnode = &self.spec.devnodes[devnode_index];
                        let progress = finish_filter_failure(
                            device_id,
                            pending.resource_plan,
                            &self.spec.service_name,
                            &devnode.instance_id,
                            self.options,
                            status,
                            &mut self.report,
                        );
                        if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress)
                        {
                            return outcome;
                        }
                    }
                    Ok(driver_launch::HostedFilterRequirementsOutcome::Filtered {
                        requirements,
                    }) => {
                        let pending = self
                            .pending_filter
                            .take()
                            .expect("filter owner disappeared");
                        let devnode = &self.spec.devnodes[devnode_index];
                        let progress = start_filtered_devnode(
                            device_id,
                            pending.resource_plan,
                            requirements,
                            &self.spec.service_name,
                            &devnode.instance_id,
                            self.options,
                            &mut self.report,
                        );
                        if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress)
                        {
                            return outcome;
                        }
                    }
                }
                continue;
            }
            match self.coordinator.phase() {
                nt_driver_start::BatchPhase::Complete => {
                    return OwnedHostedPnpStartProgress::Complete(finalize_batch(self.report));
                }
                nt_driver_start::BatchPhase::OwnershipLost { status } => {
                    return OwnedHostedPnpStartProgress::OwnershipLost(
                        HostedPnpStartBatchFailure {
                            status: nt_status::NtStatus(status as i32),
                            teardown_blocked: true,
                        },
                    );
                }
                nt_driver_start::BatchPhase::Awaiting {
                    devnode_index,
                    irp_id,
                } => {
                    let devnode = &self.spec.devnodes[devnode_index];
                    match observe_canonical_start(irp_id, false, pump_before_observe) {
                        CanonicalStartDisposition::Terminal {
                            status, receipt, ..
                        } => {
                            assert_eq!(
                                self.report.pending, 1,
                                "START pending count lost ownership"
                            );
                            self.report.pending -= 1;
                            self.coordinator
                                .observe_terminal(irp_id)
                                .expect("exact START terminal observation rejected");
                            let device_id = self.pending_device_id;
                            finish_started_devnode(
                                device_id,
                                &self.spec.service_name,
                                &devnode.instance_id,
                                self.options,
                                status,
                                false,
                                &mut self.report,
                            );
                            if let Some(receipt) = receipt {
                                self.retire_reserved_critical_start(devnode_index, status, &receipt);
                                self.retain_start_receipt(receipt);
                            }
                            self.pending_device_id = 0;
                            if !status.is_success() {
                                self.coordinator
                                    .stop()
                                    .expect("terminal START failure could not stop batch");
                            } else {
                                return self.schedule_initial_bus_relations(devnode_index, device_id);
                            }
                        }
                        CanonicalStartDisposition::OwnershipLost {
                            irp_id,
                            transport_status,
                            receipt,
                            ..
                        } => {
                            assert_eq!(
                                self.report.pending, 1,
                                "START pending count lost ownership"
                            );
                            self.report.pending -= 1;
                            record_start_indeterminate(&mut self.report, transport_status, false);
                            print_start_indeterminate(
                                self.options.trace,
                                &self.spec.service_name,
                                &devnode.instance_id,
                                transport_status,
                            );
                            self.coordinator
                                .lose_ownership(irp_id, transport_status.raw() as u32)
                                .expect("lost START ownership did not match exact IRP");
                            self.retain_start_ownership_lost(irp_id, receipt);
                        }
                        CanonicalStartDisposition::Pending { .. } => {
                            return OwnedHostedPnpStartProgress::AwaitingCompletion;
                        }
                    }
                }
                nt_driver_start::BatchPhase::Ready => {
                    if !flat_root_add_device_permit {
                        return OwnedHostedPnpStartProgress::AwaitingCompletion;
                    }
                    if defer_unrelated_start_during_native_drain(false) {
                        return OwnedHostedPnpStartProgress::AwaitingCompletion;
                    }
                    flat_root_add_device_permit = false;
                    let (devnode_index, _) = self.next_admissible_devnode()
                        .expect("Ready START batch has no unentered devnode");
                    self.coordinator.bring_forward(devnode_index)
                        .expect("an unentered devnode could not take the START cursor");
                    let devnode = &self.spec.devnodes[devnode_index];
                    let progress = start_one_devnode(
                        self.coordinator.driver_id(),
                        &self.spec.service_name,
                        self.spec.class_guid.as_deref(),
                        HostedPnpDevnodeStart {
                            instance_id: &devnode.instance_id,
                            driver_key: devnode.driver_key.as_deref(),
                            linkage_export: devnode.linkage_export.as_deref(),
                            hardware_ids: &devnode.hardware_ids,
                            compatible_ids: &devnode.compatible_ids,
                        },
                        self.requires_accepted_bus_pdo(devnode_index),
                        self.options,
                        &mut self.report,
                    );
                    if let Some(outcome) = self.apply_devnode_progress(devnode_index, progress) {
                        return outcome;
                    }
                }
                nt_driver_start::BatchPhase::Dispatching { .. } => {
                    panic!("START batch escaped while a devnode dispatch was active");
                }
            }
        }
    }
}

/// A parked AddDevice turn keeps every other devnode's START unentered (#658). The
/// parked-turn owner decides; a deferred START waits in `pending_grant_admission` until the turn ends.
fn start_waits_for_parked_turn() -> bool {
    let root = crate::service_sec_image::require_root(b"start-admission");
    crate::service_sec_image::start_device_admission(&root)
        == nt_driver_start::StartDeviceAdmission::AfterParkedTurn
}

fn defer_unrelated_start_during_native_drain(exact_boot_controller: bool) -> bool {
    let phase: CutoverPhase = crate::boot_storage_dma_handoff::native_storage_cutover_phase();
    !phase.admit_unentered_start(exact_boot_controller)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedPnpRebalanceStage {
    QueryStop,
    AwaitingLifecycle {
        minor: nt_pnp_manager::PnpMinor,
        irp_id: u64,
        failure_status: Option<nt_status::NtStatus>,
    },
    Stop,
    CancelStop {
        failure_status: nt_status::NtStatus,
    },
    Restart,
    Complete,
    OwnershipLost,
}

pub(crate) enum OwnedHostedPnpRebalanceProgress {
    AwaitingCompletion,
    Complete(Result<HostedPnpStartReport, HostedPnpStartBatchFailure>),
    OwnershipLost(HostedPnpStartBatchFailure),
}

/// Own QUERY_STOP/STOP/CANCEL_STOP and restart of one existing canonical FDO stack.
pub(crate) struct OwnedHostedPnpRebalance {
    device_id: u64,
    stage: HostedPnpRebalanceStage,
    restart: OwnedHostedPnpStartBatch,
    terminal: Option<Result<HostedPnpStartReport, HostedPnpStartBatchFailure>>,
    ownership_failure: Option<HostedPnpStartBatchFailure>,
}

impl OwnedHostedPnpRebalance {
    pub(crate) fn new(
        device_id: u64,
        driver_id: u64,
        driver_ready_for_pnp: bool,
        spec: DriverServiceLaunchSpec,
    ) -> Self {
        Self {
            device_id,
            stage: HostedPnpRebalanceStage::QueryStop,
            restart: OwnedHostedPnpStartBatch::new_for_driver(
                driver_id,
                driver_ready_for_pnp,
                spec,
                HostedPnpStartOptions::rebalance(),
            ),
            terminal: None,
            ownership_failure: None,
        }
    }

    pub(crate) fn needs_completion_redrive(&self) -> bool {
        matches!(
            self.stage,
            HostedPnpRebalanceStage::AwaitingLifecycle { .. } | HostedPnpRebalanceStage::Restart
        ) && (matches!(
            self.stage,
            HostedPnpRebalanceStage::AwaitingLifecycle { .. }
        ) || self.restart.needs_completion_redrive())
    }

    pub(crate) unsafe fn drive(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpRebalanceProgress {
        self.drive_inner(actions, true, false)
    }

    pub(crate) unsafe fn drive_after_completion_pump(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpRebalanceProgress {
        self.drive_inner(actions, false, false)
    }

    pub(crate) unsafe fn drive_flat_root_add_device(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpRebalanceProgress {
        self.drive_inner(actions, false, true)
    }

    pub(crate) fn flat_root_add_device_readiness(&self) -> nt_driver_start::AddDeviceReadiness {
        if self.stage != HostedPnpRebalanceStage::Restart {
            return nt_driver_start::AddDeviceReadiness::NotReady;
        }
        self.restart.flat_root_add_device_readiness()
    }

    pub(crate) fn next_devnode_identity(&self) -> (&str, Option<&str>) {
        self.restart.next_devnode_identity()
    }

    pub(crate) fn add_device_wait_stage(&self) -> bool {
        self.stage == HostedPnpRebalanceStage::Restart
            && self.restart.wait_stage() == HostedPnpWaitStage::AddDevice
    }

    pub(crate) fn needs_add_device_child_step(&self) -> bool {
        self.add_device_wait_stage() && self.restart.needs_add_device_child_step()
    }

    pub(crate) fn root_add_device_observation(&self)
        -> Option<(nt_driver_start::ParkedAddDeviceDisposition, u64)>
    {
        self.add_device_wait_stage().then(|| self.restart.root_add_device_observation()).flatten()
    }

    pub(crate) fn record_add_device_child_step(
        &mut self, step: crate::service_sec_image::NestedChildStep,
    ) -> Result<AddDeviceStepDeposit, crate::service_sec_image::NestedChildStep> {
        if !self.add_device_wait_stage() { return Err(step) }
        self.restart.record_add_device_child_step(step)
    }

    pub(crate) fn hang_add_device_on_quarantined_connect(
        &mut self,
    ) -> Option<(&str, driver_launch::QuarantinedConnect)> {
        if !self.add_device_wait_stage() { return None }
        self.restart.hang_add_device_on_quarantined_connect()
    }

    pub(crate) fn fail_uncertain_add_device(&mut self) -> Option<&str> {
        if !self.add_device_wait_stage() { return None }
        self.restart.fail_uncertain_add_device()
    }

    pub(crate) fn add_device_child_action(&self, epoch: u64) -> nt_driver_start::AddDeviceChildAction {
        self.restart.add_device_child_action(epoch)
    }

    pub(crate) fn observe_add_device_child_refused(&mut self, epoch: u64) {
        if self.add_device_wait_stage() { self.restart.observe_add_device_child_refused(epoch) }
    }

    pub(crate) fn retain_add_device_refusal(
        &mut self, refused: RetainedAddDeviceRefusal,
    ) -> Result<(), RetainedAddDeviceRefusal> {
        if !self.add_device_wait_stage() { return Err(refused) }
        self.restart.retain_add_device_refusal(refused)
    }

    pub(crate) fn take_add_device_refusal(&mut self) -> Option<RetainedAddDeviceRefusal> {
        if !self.add_device_wait_stage() { return None }
        self.restart.take_add_device_refusal()
    }

    fn fail_terminal(&mut self, failure: HostedPnpStartBatchFailure) {
        self.terminal = Some(Err(failure));
        self.stage = HostedPnpRebalanceStage::Complete;
    }

    fn lose_ownership(&mut self, status: nt_status::NtStatus) {
        self.ownership_failure = Some(HostedPnpStartBatchFailure {
            status,
            teardown_blocked: true,
        });
        self.stage = HostedPnpRebalanceStage::OwnershipLost;
    }

    unsafe fn dispatch_lifecycle(
        &mut self,
        minor: nt_pnp_manager::PnpMinor,
        failure_status: Option<nt_status::NtStatus>,
    ) -> Option<OwnedHostedPnpRebalanceProgress> {
        match driver_launch::dispatch_hosted_pnp_lifecycle_canonical(self.device_id, minor) {
            Ok(driver_launch::HostedPnpLifecycleOutcome::Complete { driver_status }) => {
                self.finish_lifecycle(minor, driver_status, failure_status);
                None
            }
            Ok(driver_launch::HostedPnpLifecycleOutcome::Pending { irp_id })
            | Ok(driver_launch::HostedPnpLifecycleOutcome::RepairRequired { irp_id, .. }) => {
                self.stage = HostedPnpRebalanceStage::AwaitingLifecycle {
                    minor,
                    irp_id,
                    failure_status,
                };
                Some(OwnedHostedPnpRebalanceProgress::AwaitingCompletion)
            }
            Ok(driver_launch::HostedPnpLifecycleOutcome::Indeterminate {
                transport_status,
                ..
            }) => {
                self.lose_ownership(transport_status);
                Some(OwnedHostedPnpRebalanceProgress::OwnershipLost(
                    self.ownership_failure
                        .expect("rebalance barrier disappeared"),
                ))
            }
            Err(status) => {
                if minor == nt_pnp_manager::PnpMinor::StopDevice {
                    self.stage = HostedPnpRebalanceStage::CancelStop {
                        failure_status: status,
                    };
                    None
                } else if minor == nt_pnp_manager::PnpMinor::CancelStopDevice {
                    self.lose_ownership(failure_status.unwrap_or(status));
                    Some(OwnedHostedPnpRebalanceProgress::OwnershipLost(
                        self.ownership_failure
                            .expect("rebalance barrier disappeared"),
                    ))
                } else {
                    self.fail_terminal(HostedPnpStartBatchFailure {
                        status: failure_status.unwrap_or(status),
                        teardown_blocked: false,
                    });
                    None
                }
            }
        }
    }

    fn finish_lifecycle(
        &mut self,
        minor: nt_pnp_manager::PnpMinor,
        driver_status: nt_status::NtStatus,
        failure_status: Option<nt_status::NtStatus>,
    ) {
        match minor {
            nt_pnp_manager::PnpMinor::QueryStopDevice if driver_status.is_success() => {
                self.stage = HostedPnpRebalanceStage::Stop;
            }
            nt_pnp_manager::PnpMinor::QueryStopDevice => {
                self.stage = HostedPnpRebalanceStage::CancelStop {
                    failure_status: driver_status,
                };
            }
            nt_pnp_manager::PnpMinor::StopDevice => {
                self.stage = HostedPnpRebalanceStage::Restart;
            }
            nt_pnp_manager::PnpMinor::CancelStopDevice => {
                self.fail_terminal(HostedPnpStartBatchFailure {
                    status: failure_status.unwrap_or(driver_status),
                    teardown_blocked: false,
                });
            }
            _ => self.lose_ownership(nt_status::NtStatus::INVALID_DEVICE_REQUEST),
        }
    }

    unsafe fn drive_inner(&mut self, actions: PnpDeviceActions, pump_before_observe: bool,
        flat_root_add_device_permit: bool) -> OwnedHostedPnpRebalanceProgress {
        if actions.held() {
            return OwnedHostedPnpRebalanceProgress::AwaitingCompletion;
        }
        loop {
            match self.stage {
                HostedPnpRebalanceStage::QueryStop => {
                    if let Some(progress) =
                        self.dispatch_lifecycle(nt_pnp_manager::PnpMinor::QueryStopDevice, None)
                    {
                        return progress;
                    }
                }
                HostedPnpRebalanceStage::Stop => {
                    if let Some(progress) =
                        self.dispatch_lifecycle(nt_pnp_manager::PnpMinor::StopDevice, None)
                    {
                        return progress;
                    }
                }
                HostedPnpRebalanceStage::CancelStop { failure_status } => {
                    if let Some(progress) = self.dispatch_lifecycle(
                        nt_pnp_manager::PnpMinor::CancelStopDevice,
                        Some(failure_status),
                    ) {
                        return progress;
                    }
                }
                HostedPnpRebalanceStage::AwaitingLifecycle {
                    minor,
                    irp_id,
                    failure_status,
                } => {
                    if pump_before_observe {
                        let _ = driver_launch::pump_hosted_io_completions();
                    }
                    match driver_launch::observe_hosted_pnp_lifecycle(irp_id, minor) {
                        Ok(driver_launch::HostedPnpLifecycleObservation::AwaitingCompletion) => {
                            return OwnedHostedPnpRebalanceProgress::AwaitingCompletion;
                        }
                        Ok(driver_launch::HostedPnpLifecycleObservation::Terminal {
                            driver_status,
                        }) => {
                            self.finish_lifecycle(minor, driver_status, failure_status);
                        }
                        Ok(driver_launch::HostedPnpLifecycleObservation::Indeterminate {
                            transport_status,
                        })
                        | Err(transport_status) => {
                            self.lose_ownership(transport_status);
                        }
                    }
                }
                HostedPnpRebalanceStage::Restart => {
                    let progress = if flat_root_add_device_permit {
                        self.restart.drive_flat_root_add_device(actions)
                    } else if pump_before_observe {
                        self.restart.drive(actions)
                    } else {
                        self.restart.drive_after_completion_pump(actions)
                    };
                    match progress {
                        OwnedHostedPnpStartProgress::AwaitingCompletion => {
                            return OwnedHostedPnpRebalanceProgress::AwaitingCompletion;
                        }
                        OwnedHostedPnpStartProgress::Complete(result) => {
                            self.terminal = Some(result);
                            self.stage = HostedPnpRebalanceStage::Complete;
                        }
                        OwnedHostedPnpStartProgress::OwnershipLost(failure) => {
                            self.ownership_failure = Some(failure);
                            self.stage = HostedPnpRebalanceStage::OwnershipLost;
                        }
                    }
                }
                HostedPnpRebalanceStage::Complete => {
                    return OwnedHostedPnpRebalanceProgress::Complete(
                        self.terminal
                            .expect("terminal rebalance has no retained result"),
                    );
                }
                HostedPnpRebalanceStage::OwnershipLost => {
                    return OwnedHostedPnpRebalanceProgress::OwnershipLost(
                        self.ownership_failure
                            .expect("indeterminate rebalance has no retained barrier"),
                    );
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum HostedPnpRemovalKind {
    Orderly,
    Surprise,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HostedPnpRemovalStage {
    QueryRemove,
    SurpriseRemove,
    AwaitingLifecycle {
        minor: nt_pnp_manager::PnpMinor,
        irp_id: u64,
        failure_status: Option<nt_status::NtStatus>,
    },
    Remove,
    CancelRemove {
        failure_status: nt_status::NtStatus,
    },
    Complete,
    OwnershipLost,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct HostedPnpRemovalFailure {
    pub(crate) status: nt_status::NtStatus,
    pub(crate) teardown_blocked: bool,
}

pub(crate) enum OwnedHostedPnpRemovalProgress {
    AwaitingCompletion,
    Complete(Result<(), HostedPnpRemovalFailure>),
    OwnershipLost(HostedPnpRemovalFailure),
}

/// Own an orderly QUERY_REMOVE/CANCEL_REMOVE/REMOVE sequence or a bus-loss
/// SURPRISE_REMOVE/REMOVE sequence for one exact canonical function stack.
pub(crate) struct OwnedHostedPnpRemoval {
    device_id: u64,
    kind: HostedPnpRemovalKind,
    stage: HostedPnpRemovalStage,
    terminal: Option<Result<(), HostedPnpRemovalFailure>>,
    ownership_failure: Option<HostedPnpRemovalFailure>,
}

impl OwnedHostedPnpRemoval {
    pub(crate) fn new(device_id: u64, kind: HostedPnpRemovalKind) -> Self {
        Self {
            device_id,
            kind,
            stage: match kind {
                HostedPnpRemovalKind::Orderly => HostedPnpRemovalStage::QueryRemove,
                HostedPnpRemovalKind::Surprise => HostedPnpRemovalStage::SurpriseRemove,
            },
            terminal: None,
            ownership_failure: None,
        }
    }

    pub(crate) fn needs_completion_redrive(&self) -> bool {
        matches!(self.stage, HostedPnpRemovalStage::AwaitingLifecycle { .. })
    }

    pub(crate) unsafe fn drive(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpRemovalProgress {
        self.drive_inner(actions, true)
    }

    pub(crate) unsafe fn drive_after_completion_pump(&mut self, actions: PnpDeviceActions)
        -> OwnedHostedPnpRemovalProgress {
        self.drive_inner(actions, false)
    }

    fn fail_terminal(&mut self, status: nt_status::NtStatus) {
        self.terminal = Some(Err(HostedPnpRemovalFailure {
            status,
            teardown_blocked: false,
        }));
        self.stage = HostedPnpRemovalStage::Complete;
    }

    fn lose_ownership(&mut self, status: nt_status::NtStatus) {
        self.ownership_failure = Some(HostedPnpRemovalFailure {
            status,
            teardown_blocked: true,
        });
        self.stage = HostedPnpRemovalStage::OwnershipLost;
    }

    unsafe fn dispatch_lifecycle(
        &mut self,
        minor: nt_pnp_manager::PnpMinor,
        failure_status: Option<nt_status::NtStatus>,
    ) -> Option<OwnedHostedPnpRemovalProgress> {
        match driver_launch::dispatch_hosted_pnp_lifecycle_canonical(self.device_id, minor) {
            Ok(driver_launch::HostedPnpLifecycleOutcome::Complete { driver_status }) => {
                self.finish_lifecycle(minor, driver_status, failure_status);
                None
            }
            Ok(driver_launch::HostedPnpLifecycleOutcome::Pending { irp_id })
            | Ok(driver_launch::HostedPnpLifecycleOutcome::RepairRequired { irp_id, .. }) => {
                self.stage = HostedPnpRemovalStage::AwaitingLifecycle {
                    minor,
                    irp_id,
                    failure_status,
                };
                Some(OwnedHostedPnpRemovalProgress::AwaitingCompletion)
            }
            Ok(driver_launch::HostedPnpLifecycleOutcome::Indeterminate {
                transport_status,
                ..
            }) => {
                self.lose_ownership(transport_status);
                Some(OwnedHostedPnpRemovalProgress::OwnershipLost(
                    self.ownership_failure
                        .expect("removal ownership barrier disappeared"),
                ))
            }
            Err(status) => {
                if minor == nt_pnp_manager::PnpMinor::RemoveDevice
                    && self.kind == HostedPnpRemovalKind::Orderly
                {
                    self.stage = HostedPnpRemovalStage::CancelRemove {
                        failure_status: failure_status.unwrap_or(status),
                    };
                    None
                } else if minor == nt_pnp_manager::PnpMinor::CancelRemoveDevice
                    || minor == nt_pnp_manager::PnpMinor::RemoveDevice
                        && self.kind == HostedPnpRemovalKind::Surprise
                {
                    self.lose_ownership(failure_status.unwrap_or(status));
                    Some(OwnedHostedPnpRemovalProgress::OwnershipLost(
                        self.ownership_failure
                            .expect("removal ownership barrier disappeared"),
                    ))
                } else {
                    self.fail_terminal(failure_status.unwrap_or(status));
                    None
                }
            }
        }
    }

    fn finish_lifecycle(
        &mut self,
        minor: nt_pnp_manager::PnpMinor,
        driver_status: nt_status::NtStatus,
        failure_status: Option<nt_status::NtStatus>,
    ) {
        match minor {
            nt_pnp_manager::PnpMinor::QueryRemoveDevice if driver_status.is_success() => {
                self.stage = HostedPnpRemovalStage::Remove;
            }
            nt_pnp_manager::PnpMinor::QueryRemoveDevice => {
                self.stage = HostedPnpRemovalStage::CancelRemove {
                    failure_status: nt_status::NtStatus(0x8000_0028u32 as i32),
                };
            }
            nt_pnp_manager::PnpMinor::CancelRemoveDevice => {
                self.fail_terminal(failure_status.unwrap_or(driver_status));
            }
            nt_pnp_manager::PnpMinor::SurpriseRemoval => {
                self.stage = HostedPnpRemovalStage::Remove;
            }
            nt_pnp_manager::PnpMinor::RemoveDevice => {
                self.terminal = Some(Ok(()));
                self.stage = HostedPnpRemovalStage::Complete;
            }
            _ => self.lose_ownership(nt_status::NtStatus::INVALID_DEVICE_REQUEST),
        }
    }

    unsafe fn drive_inner(&mut self, actions: PnpDeviceActions, pump_before_observe: bool)
        -> OwnedHostedPnpRemovalProgress {
        if actions.held() {
            return OwnedHostedPnpRemovalProgress::AwaitingCompletion;
        }
        loop {
            match self.stage {
                HostedPnpRemovalStage::QueryRemove => {
                    if let Some(progress) =
                        self.dispatch_lifecycle(nt_pnp_manager::PnpMinor::QueryRemoveDevice, None)
                    {
                        return progress;
                    }
                }
                HostedPnpRemovalStage::SurpriseRemove => {
                    if let Some(progress) =
                        self.dispatch_lifecycle(nt_pnp_manager::PnpMinor::SurpriseRemoval, None)
                    {
                        return progress;
                    }
                }
                HostedPnpRemovalStage::Remove => {
                    if let Some(progress) =
                        self.dispatch_lifecycle(nt_pnp_manager::PnpMinor::RemoveDevice, None)
                    {
                        return progress;
                    }
                }
                HostedPnpRemovalStage::CancelRemove { failure_status } => {
                    if let Some(progress) = self.dispatch_lifecycle(
                        nt_pnp_manager::PnpMinor::CancelRemoveDevice,
                        Some(failure_status),
                    ) {
                        return progress;
                    }
                }
                HostedPnpRemovalStage::AwaitingLifecycle {
                    minor,
                    irp_id,
                    failure_status,
                } => {
                    if pump_before_observe {
                        let _ = driver_launch::pump_hosted_io_completions();
                    }
                    match driver_launch::observe_hosted_pnp_lifecycle(irp_id, minor) {
                        Ok(driver_launch::HostedPnpLifecycleObservation::AwaitingCompletion) => {
                            return OwnedHostedPnpRemovalProgress::AwaitingCompletion;
                        }
                        Ok(driver_launch::HostedPnpLifecycleObservation::Terminal {
                            driver_status,
                        }) => self.finish_lifecycle(minor, driver_status, failure_status),
                        Ok(driver_launch::HostedPnpLifecycleObservation::Indeterminate {
                            transport_status,
                        })
                        | Err(transport_status) => self.lose_ownership(transport_status),
                    }
                }
                HostedPnpRemovalStage::Complete => {
                    return OwnedHostedPnpRemovalProgress::Complete(
                        self.terminal
                            .expect("terminal removal has no retained result"),
                    );
                }
                HostedPnpRemovalStage::OwnershipLost => {
                    return OwnedHostedPnpRemovalProgress::OwnershipLost(
                        self.ownership_failure
                            .expect("indeterminate removal has no retained barrier"),
                    );
                }
            }
        }
    }
}

struct HostedPnpDevnodeStart<'a, H, C> {
    instance_id: &'a str,
    driver_key: Option<&'a str>,
    linkage_export: Option<&'a str>,
    hardware_ids: &'a [H],
    compatible_ids: &'a [C],
}

fn finalize_batch(
    report: HostedPnpStartReport,
) -> Result<HostedPnpStartReport, HostedPnpStartBatchFailure> {
    if report.indeterminate != 0 {
        Err(HostedPnpStartBatchFailure {
            status: nt_status::NtStatus(report.first_indeterminate as i32),
            teardown_blocked: true,
        })
    } else if report.pending != 0 {
        Err(HostedPnpStartBatchFailure {
            status: nt_status::NtStatus::PENDING,
            teardown_blocked: true,
        })
    } else if report.first_error != 0 {
        Err(HostedPnpStartBatchFailure {
            status: nt_status::NtStatus(report.first_error as i32),
            teardown_blocked: report.add_device_count != 0,
        })
    } else if report.terminal != report.attempted || report.started != report.attempted {
        Err(HostedPnpStartBatchFailure {
            status: nt_status::NtStatus::UNSUCCESSFUL,
            teardown_blocked: report.add_device_count != 0,
        })
    } else {
        Ok(report)
    }
}

pub(crate) enum PreparedHostedResourcePlan {
    BusReportedBusNumber {
        resources: nt_pnp_manager::BusReportedBusNumberStart,
    },
    BusOwnedRoot {
        resources: driver_launch::HostedBusOwnedRootResources,
    },
    Pci {
        bus_resources: DevnodePciBusResources,
        accepted_properties: Option<(Vec<u8>, Vec<u8>)>,
        window: HostedPnpPciResourceDescriptor,
        lease: nt_pnp_context::ContextLease,
    },
    PciNoResources {
        provider: nt_pnp_manager::AcceptedPdoProviderAuthority,
        child: nt_pnp_manager::DevnodeIdentity,
        device: nt_pnp::PciDevice,
    },
    Platform {
        grant: DevnodeRootResourceGrant,
        window: HostedPnpPlatformResourceDescriptor,
        lease: nt_pnp_context::ContextLease,
    },
    AcpiChild {
        resources: driver_launch::HostedAcceptedAcpiChildResources,
        ports: Vec<nt_cm_resources::PortDescriptor>,
        interrupt: nt_cm_resources::InterruptDescriptor,
        lease: nt_pnp_context::ContextLease,
    },
    AcpiChildNoResources {
        provider: nt_pnp_manager::AcceptedPdoProviderAuthority,
        child: nt_pnp_manager::DevnodeIdentity,
    },
    AcceptedBusNoResources {
        provider: nt_pnp_manager::AcceptedPdoProviderAuthority,
        child: nt_pnp_manager::DevnodeIdentity,
    },
    None,
}

impl PreparedHostedResourcePlan {
    fn is_boot_storage_controller(&self) -> bool {
        matches!(self, Self::Pci { bus_resources, .. }
            if crate::boot_storage_dma_handoff::is_boot_storage_controller(&bus_resources.device))
    }

    unsafe fn prepare_boot_storage_controller_window(
        &mut self,
    ) -> Result<Option<nt_pnp_context::ContextLeaseIdentity>, nt_status::NtStatus> {
        match self {
            Self::Pci { bus_resources, window, lease, .. }
                if crate::boot_storage_dma_handoff::is_boot_storage_controller(&bus_resources.device) =>
            {
                trace_boot_ahci_grant_once(1, b"prepare-enter");
                let device = &bus_resources.device;
                let mapped = match crate::request_hosted_pnp_pci_dma_window(
                    lease.identity(), device.bus, device.dev, device.func,
                ) {
                    Ok(mapped) => mapped,
                    Err(status) => {
                        trace_boot_ahci_grant_once(2, b"prepare-error");
                        return Err(status);
                    }
                };
                if !mapped.matches(device) || !mapped.dma_grant_valid() {
                    trace_boot_ahci_grant_once(4, b"prepare-invalid-grant");
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }
                *window = mapped;
                trace_boot_ahci_grant_once(8, b"prepare-mapped");
                Ok(Some(lease.identity()))
            }
            _ => Ok(None),
        }
    }

    fn grant_admission(&self) -> crate::boot_storage_dma_handoff::ControllerGrantAdmission {
        match self {
            Self::Pci { bus_resources, window, lease, .. } => {
                crate::boot_storage_dma_handoff::admit_hosted_pci_controller_grant(
                    lease.identity(), &bus_resources.device, window,
                )
            }
            Self::BusReportedBusNumber { .. } | Self::BusOwnedRoot { .. }
            | Self::PciNoResources { .. } | Self::Platform { .. }
            | Self::AcpiChild { .. } | Self::AcpiChildNoResources { .. }
            | Self::AcceptedBusNoResources { .. }
            | Self::None => crate::boot_storage_dma_handoff::ControllerGrantAdmission::Current,
        }
    }

    fn native_property_blobs(&self) -> (Option<&[u8]>, Option<&[u8]>) {
        match self {
            Self::BusReportedBusNumber { resources } => (Some(&resources.raw_resources), None),
            Self::BusOwnedRoot { resources } => (
                Some(&resources.snapshot.raw_resources),
                Some(&resources.snapshot.resource_requirements),
            ),
            Self::Pci { bus_resources, accepted_properties, .. } => accepted_properties
                .as_ref()
                .map(|(raw, requirements)| (Some(raw.as_slice()), Some(requirements.as_slice())))
                .unwrap_or((
                    Some(&bus_resources.raw_boot_resources),
                    Some(&bus_resources.resource_requirements),
                )),
            Self::Platform { grant, .. } => (
                Some(&grant.raw_boot_resources),
                Some(&grant.resource_requirements),
            ),
            Self::AcpiChild { resources, .. } => (
                Some(&resources.raw_resources),
                Some(&resources.resource_requirements),
            ),
            Self::PciNoResources { .. } | Self::AcpiChildNoResources { .. }
            | Self::AcceptedBusNoResources { .. } | Self::None => (None, None),
        }
    }

    unsafe fn release_context_lease(self) -> Result<(), nt_status::NtStatus> {
        let lease = match self {
            Self::Pci { lease, .. } | Self::Platform { lease, .. }
            | Self::AcpiChild { lease, .. } => lease,
            Self::BusReportedBusNumber { .. } | Self::BusOwnedRoot { .. }
            | Self::PciNoResources { .. } | Self::AcpiChildNoResources { .. }
            | Self::AcceptedBusNoResources { .. }
            | Self::None => return Ok(()),
        };
        release_hosted_pnp_context_lease(lease.into_identity())
    }

    unsafe fn interrupt_route_admission(
        &self,
    ) -> crate::hosted_pci_topology::HostedPciInterruptRouteAdmission {
        match self {
            Self::Pci { bus_resources, .. } => {
                crate::hosted_pci_topology::hosted_pci_interrupt_route_admission(
                    &bus_resources.device,
                )
            }
            Self::BusReportedBusNumber { .. } | Self::BusOwnedRoot { .. }
            | Self::Platform { .. }
            | Self::AcpiChild { .. } | Self::PciNoResources { .. }
            | Self::AcpiChildNoResources { .. }
            | Self::AcceptedBusNoResources { .. }
            | Self::None => {
                crate::hosted_pci_topology::HostedPciInterruptRouteAdmission::Current
            }
        }
    }
}

unsafe fn release_context_lease_after_error(
    lease: nt_pnp_context::ContextLease,
    status: nt_status::NtStatus,
) -> nt_status::NtStatus {
    release_hosted_pnp_context_lease(lease.into_identity())
        .err()
        .unwrap_or(status)
}

struct PreparedHostedDevnode {
    pdo_description: Option<driver_launch::HostedPdoDescription>,
    resource_plan: PreparedHostedResourcePlan,
}

pub(super) fn acpi_child_reported_interrupt(
    raw: &[u8],
) -> Result<Option<nt_pnp::PlatformInterruptResource>, nt_status::NtStatus> {
    let invalid = nt_status::NtStatus::INVALID_DEVICE_REQUEST;
    if nt_cm_resources::validate_cm_resource_list_extent(raw).map_err(|_| invalid)? != raw.len()
        || u32::from_le_bytes(raw.get(0..4).ok_or(invalid)?.try_into().unwrap()) != 1
    {
        return Err(invalid);
    }
    let count = u32::from_le_bytes(raw.get(16..20).ok_or(invalid)?.try_into().unwrap()) as usize;
    let mut interrupt = None;
    for index in 0..count {
        let offset = 20usize.checked_add(index.checked_mul(nt_cm_resources::PARTIAL_DESCRIPTOR_SIZE)
            .ok_or(invalid)?).ok_or(invalid)?;
        let descriptor = raw.get(offset..offset + nt_cm_resources::PARTIAL_DESCRIPTOR_SIZE)
            .ok_or(invalid)?;
        if descriptor[0] == nt_cm_resources::CM_RESOURCE_TYPE_INTERRUPT {
            if interrupt.is_some() { return Err(invalid); }
            let level = u32::from_le_bytes(descriptor[4..8].try_into().unwrap());
            let flags = u16::from_le_bytes(descriptor[2..4].try_into().unwrap());
            if level == 0 || !matches!(flags,
                nt_cm_resources::CM_RESOURCE_INTERRUPT_LATCHED
                    | nt_cm_resources::CM_RESOURCE_INTERRUPT_LEVEL_SENSITIVE)
            {
                return Err(invalid);
            }
            interrupt = Some(nt_pnp::PlatformInterruptResource {
                level,
                vector: level,
                affinity: 1,
                latched: flags == nt_cm_resources::CM_RESOURCE_INTERRUPT_LATCHED,
                shared: descriptor[1] == nt_cm_resources::CM_RESOURCE_SHARE_SHARED,
            });
        }
    }
    Ok(interrupt)
}

unsafe fn prepare_current_hosted_devnode<H>(
    bus_pdo: Option<u64>,
    require_accepted_bus_pdo: bool,
    instance_id: &str,
    hardware_ids: &[H],
) -> Result<PreparedHostedDevnode, nt_status::NtStatus>
where
    H: AsRef<str>,
{
    if require_accepted_bus_pdo && bus_pdo.is_none() {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }
    if let Some(pdo_device_id) = bus_pdo {
        let bus_number = driver_launch::prepare_hosted_bus_pdo_bus_number_start(
            instance_id, pdo_device_id,
        )?;

        if let Some(resources) = bus_number {
            return Ok(PreparedHostedDevnode {
                pdo_description: None,
                resource_plan: PreparedHostedResourcePlan::BusReportedBusNumber { resources },
            });
        }
    }

    let lease = acquire_hosted_pnp_context_lease()?;
    if let Some(pdo) = bus_pdo {
        match driver_launch::hosted_accepted_bus_owned_root_resources(instance_id, pdo) {
            Ok(Some(resources)) => {
                release_hosted_pnp_context_lease(lease.into_identity())?;
                return Ok(PreparedHostedDevnode {
                    pdo_description: None,
                    resource_plan: PreparedHostedResourcePlan::BusOwnedRoot { resources },
                });
            }
            Ok(None) => {}
            Err(status) => {
                driver_launch::trace_hosted_bus_resource_refusal(
                    b"bus-owned-root", instance_id, pdo, status,
                );
                return Err(release_context_lease_after_error(lease, status));
            }
        }
        let accepted = match driver_launch::hosted_accepted_acpi_child_resources(instance_id, pdo) {
            Ok(accepted) => accepted,
            Err(status) => {
                driver_launch::trace_hosted_bus_resource_refusal(
                    b"accepted-acpi", instance_id, pdo, status,
                );
                return Err(release_context_lease_after_error(lease, status));
            }
        };

        if let Some(driver_launch::AcceptedAcpiChildResources::NoResources { provider, child }) = accepted {
            release_hosted_pnp_context_lease(lease.into_identity())?;
            return Ok(PreparedHostedDevnode {
                pdo_description: None,
                resource_plan: PreparedHostedResourcePlan::AcpiChildNoResources { provider, child },
            });
        }

        if let Some(driver_launch::AcceptedAcpiChildResources::Present(resources)) = accepted {
            let admitted = (|| {
                let interrupt = acpi_child_reported_interrupt(&resources.raw_resources)?
                    .ok_or(nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;

                let admitted = nt_pnp::admit_bus_reported_platform_resources(
                    &resources.raw_resources,
                    &resources.resource_requirements,
                    &[nt_pnp::PlatformPortResource { start: 0, length: u16::MAX as u32 + 1 }],
                    interrupt,
                ).map_err(|_| nt_status::NtStatus::INVALID_DEVICE_REQUEST)?;

                let route = crate::resolve_hosted_acpi_child_interrupt(
                    &resources.interrupt_resources,
                    admitted.raw_interrupt,
                )?;

                if crate::resolve_platform_ioapic_gsi(route.gsi).is_none() {
                    return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
                }

                Ok::<_, nt_status::NtStatus>((admitted.ports, admitted.raw_interrupt))
            })();
            let (ports, interrupt) = match admitted {
                Ok(admitted) => admitted,
                Err(status) => {
                    driver_launch::trace_hosted_bus_resource_refusal(
                        b"acpi-resource-admission", instance_id, pdo, status,
                    );
                    return Err(release_context_lease_after_error(lease, status));
                }
            };
            return Ok(PreparedHostedDevnode {
                pdo_description: None,
                resource_plan: PreparedHostedResourcePlan::AcpiChild {
                    resources, ports, interrupt, lease,
                },
            });
        }
        match driver_launch::hosted_accepted_unidentified_bus_no_resources(instance_id, pdo) {
            Ok(Some((provider, child))) => {
                release_hosted_pnp_context_lease(lease.into_identity())?;
                return Ok(PreparedHostedDevnode {
                    pdo_description: None,
                    resource_plan: PreparedHostedResourcePlan::AcceptedBusNoResources { provider, child },
                });
            }
            Ok(None) => {}
            Err(status) => return Err(release_context_lease_after_error(lease, status)),
        }
    }
    // Only an accepted PCI PDO may use host PCI inventory; another bus child
    // must have supplied its exact resources or completed empty resource queries.
    if bus_pdo.is_some() && nt_pnp::parse_pci_id_pattern(instance_id).is_none() {
        return Err(release_context_lease_after_error(
            lease, nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        ));
    }
    let context = match hosted_pnp_context_description(&lease) {
        Ok(context) => context,
        Err(status) => {
            return Err(release_context_lease_after_error(lease, status));
        }
    };
    let accepted_pci_pdo = bus_pdo.filter(|_| nt_pnp::parse_pci_id_pattern(instance_id).is_some());
    let pci_device = if let Some(pdo) = accepted_pci_pdo {
        let (bus_number, address) = match driver_launch::hosted_accepted_pci_location(instance_id, pdo) {
            Ok(location) => location,
            Err(status) => return Err(release_context_lease_after_error(lease, status)),
        };
        nt_pnp::find_pci_device_for_accepted_pdo(
            &context.pci_devices,
            instance_id,
            hardware_ids,
            bus_number,
            address,
        )
    } else {
        // Host PCI inventory describes hardware; only the bus driver's accepted PDO
        // authorizes a child device identity and its resource assignment.
        None
    };

    if accepted_pci_pdo.is_some() && pci_device.is_none() {
        return Err(release_context_lease_after_error(
            lease,
            nt_status::NtStatus::INVALID_DEVICE_REQUEST,
        ));
    }

    if let Some(device) = pci_device {
        let accepted_properties = match bus_pdo {
            Some(pdo) => match driver_launch::hosted_accepted_pci_resource_properties(
                instance_id, pdo, device,
            ) {
                Ok(driver_launch::AcceptedPciResourceProperties::NoResources { provider, child }) => {
                    let device = device.clone();
                    release_hosted_pnp_context_lease(lease.into_identity())?;
                    return Ok(PreparedHostedDevnode {
                        pdo_description: None,
                        resource_plan: PreparedHostedResourcePlan::PciNoResources {
                            provider, child, device,
                        },
                    });
                }
                Ok(driver_launch::AcceptedPciResourceProperties::Present { raw, requirements }) => {
                    if let Err(status) = crate::boot_storage_dma_handoff::remember_boot_controller_pdo(pdo, device) {
                        driver_launch::trace_hosted_bus_resource_refusal(
                            b"boot-controller-pdo", instance_id, pdo, status,
                        );
                        return Err(release_context_lease_after_error(lease, status));
                    }
                    Some((raw, requirements))
                }
                Err(status) => return Err(release_context_lease_after_error(lease, status)),
            },
            None => None,
        };
        let window = context
            .pci_windows
            .iter()
            .find(|window| window.matches(device))
            .cloned();
        let Some(window) = window else {
            driver_launch::trace_hosted_bus_resource_refusal(
                b"pci-window", instance_id, bus_pdo.unwrap_or(0),
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            );
            return Err(release_context_lease_after_error(
                lease,
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            ));
        };
        let Some(bus_resources) = build_devnode_pci_bus_resources(device, None) else {
            driver_launch::trace_hosted_bus_resource_refusal(
                b"pci-bus-resources", instance_id, bus_pdo.unwrap_or(0),
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            );
            return Err(release_context_lease_after_error(
                lease,
                nt_status::NtStatus::INVALID_DEVICE_REQUEST,
            ));
        };
        let resource_publication = nt_root_bus::PdoResourcePublication {
            raw_boot_resources: nt_root_bus::BusResourceState::Present(
                bus_resources.raw_boot_resources.clone(),
            ),
            resource_requirements: nt_root_bus::BusResourceState::Present(
                bus_resources.resource_requirements.clone(),
            ),
        };
        return Ok(PreparedHostedDevnode {
            pdo_description: Some(driver_launch::HostedPdoDescription {
                bus_information: nt_pnp_manager::PnpBusInformation {
                    bus_type_guid: nt_pnp_manager::GUID_BUS_TYPE_PCI,
                    legacy_bus_type: nt_pnp_manager::INTERFACE_TYPE_PCI_BUS,
                    bus_number: device.bus as u32,
                },
                capabilities: nt_pnp_manager::PdoCapabilities {
                    removable: false,
                    eject_supported: false,
                    surprise_removal_ok: false,
                    raw_device_ok: false,
                    address: ((device.dev as u32) << 16) | device.func as u32,
                },
                resource_publication,
                translated_boot_resources: nt_pnp_manager::PropertyBlobState::Present(
                    bus_resources.translated_boot_resources.clone(),
                ),
            }),
            resource_plan: PreparedHostedResourcePlan::Pci {
                bus_resources,
                accepted_properties,
                window,
                lease,
            },
        });
    }

    let platform_window = context
        .platform_windows
        .iter()
        // A firmware-granted root window is authority for its registered instance only;
        // sharing a hardware ID does not turn a bus child into a platform root PDO.
        .find(|window| window.instance_path.eq_ignore_ascii_case(instance_id))
        .cloned();

    if let Some(window) = platform_window {
        let mut platform_memory = Vec::new();
        platform_memory
            .try_reserve_exact(window.memory.len())
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        for resource in &window.memory {
            platform_memory.push(nt_pnp::PlatformMemoryResource {
                start: resource.phys,
                length: u32::try_from(resource.len)
                    .map_err(|_| nt_status::NtStatus::INVALID_DEVICE_REQUEST)?,
                writable: resource.writable,
            });
        }
        let mut platform_ports = Vec::new();
        platform_ports
            .try_reserve_exact(window.ports.len())
            .map_err(|_| nt_status::NtStatus::INSUFFICIENT_RESOURCES)?;
        for resource in &window.ports {
            platform_ports.push(nt_pnp::PlatformPortResource {
                start: resource.base,
                length: resource.len,
            });
        }
        let profile = nt_pnp::PlatformResourceProfile {
            memory: platform_memory,
            ports: platform_ports,
            interrupt: nt_pnp::PlatformInterruptResource {
                level: window.interrupt_vector,
                vector: window.interrupt_vector,
                affinity: 1,
                latched: window.interrupt_latched,
                shared: window.interrupt_shared,
            },
        };
        let grant = build_devnode_platform_resources(&profile)
            .map_err(hosted_resource_requirements_status)?;
        let resource_publication = nt_root_bus::PdoResourcePublication {
            raw_boot_resources: nt_root_bus::BusResourceState::Present(
                grant.raw_boot_resources.clone(),
            ),
            resource_requirements: nt_root_bus::BusResourceState::Present(
                grant.resource_requirements.clone(),
            ),
        };
        return Ok(PreparedHostedDevnode {
            pdo_description: Some(driver_launch::HostedPdoDescription {
                bus_information: nt_pnp_manager::PnpBusInformation {
                    bus_type_guid: nt_pnp_manager::GUID_BUS_TYPE_INTERNAL,
                    legacy_bus_type: nt_pnp_manager::INTERFACE_TYPE_PNP_BUS,
                    bus_number: 0,
                },
                capabilities: nt_pnp_manager::PdoCapabilities {
                    removable: false,
                    eject_supported: false,
                    surprise_removal_ok: false,
                    raw_device_ok: false,
                    address: nt_pnp_manager::DEVICE_ADDRESS_UNAVAILABLE,
                },
                resource_publication,
                translated_boot_resources: nt_pnp_manager::PropertyBlobState::Present(
                    grant.translated_boot_resources.clone(),
                ),
            }),
            resource_plan: PreparedHostedResourcePlan::Platform {
                grant,
                window,
                lease,
            },
        });
    }

    release_hosted_pnp_context_lease(lease.into_identity())?;

    // An accepted bus PDO cannot be replaced by a fabricated root PDO/empty assignment.
    if bus_pdo.is_some() {
        return Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST);
    }



    Ok(PreparedHostedDevnode {
        pdo_description: Some(driver_launch::HostedPdoDescription {
            bus_information: nt_pnp_manager::PnpBusInformation {
                bus_type_guid: nt_pnp_manager::GUID_BUS_TYPE_INTERNAL,
                legacy_bus_type: nt_pnp_manager::INTERFACE_TYPE_PNP_BUS,
                bus_number: 0,
            },
            capabilities: nt_pnp_manager::PdoCapabilities {
                removable: false,
                eject_supported: false,
                surprise_removal_ok: false,
                raw_device_ok: false,
                address: nt_pnp_manager::DEVICE_ADDRESS_UNAVAILABLE,
            },
            resource_publication: nt_root_bus::PdoResourcePublication::none(),
            translated_boot_resources: nt_pnp_manager::PropertyBlobState::KnownNone,
        }),
        resource_plan: PreparedHostedResourcePlan::None,
    })
}

enum HostedPnpDevnodeProgress {
    AddDevicePending {
        resource_plan: PreparedHostedResourcePlan,
        continuation: driver_launch::HostedAddDeviceContinuation,
        blocked: bool,
        refusal: AddDeviceRefusalSlot,
    },
    UpperFilterPending {
        device_id: u64,
        resource_plan: PreparedHostedResourcePlan,
        continuation: driver_launch::UpperFilterAttachContinuation,
        blocked: bool,
        refusal: AddDeviceRefusalSlot,
    },
    UpperFilterLoadPending {
        device_id: u64,
        resource_plan: PreparedHostedResourcePlan,
        filters: UpperFilterLoad,
    },
    BusRelationPending { require_accepted_bus_pdo: bool },
    ResourceAdmissionPending,
    FilterAdmissionPending {
        device_id: u64,
        resource_plan: PreparedHostedResourcePlan,
    },
    GrantAdmissionPending {
        device_id: u64,
        resource_plan: PreparedHostedResourcePlan,
        filtered_requirements: Vec<u8>,
    },
    GrantAdmissionBlocked {
        device_id: u64,
        resource_plan: PreparedHostedResourcePlan,
        filtered_requirements: Vec<u8>,
        status: nt_status::NtStatus,
    },
    Terminal {
        device_id: u64,
        status: nt_status::NtStatus,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    },
    Pending {
        device_id: u64,
        irp_id: u64,
    },
    OwnershipLost {
        irp_id: u64,
        transport_status: nt_status::NtStatus,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    },
    FilterPending {
        device_id: u64,
        irp_id: u64,
        resource_plan: PreparedHostedResourcePlan,
    },
    FilterOwnershipLost {
        device_id: u64,
        irp_id: u64,
        resource_plan: PreparedHostedResourcePlan,
        transport_status: nt_status::NtStatus,
    },
}

/// The plan and ID storage are allocated before any filter DriverEntry is entered. The cursor
/// advances once per settled binding, even if the load crosses a root turn or a component wall.
struct UpperFilterDriverResolution {
    plan: nt_config_client::UpperFilterLaunchPlanSnapshot,
    driver_ids: Vec<u64>,
    next_binding: usize,
    pending: Option<driver_launch::PendingDriverOperation>,
    /// A retained load returned the wrong operation kind. Keep its exact typed result and
    /// ordered policy in the batch; no filter attach or later START may use it as a status.
    fenced_result: Option<Result<(), nt_status::NtStatus>>,
}

enum UpperFilterDriverResolutionProgress {
    Done(Result<LoadedUpperFilters, nt_status::NtStatus>),
    Pending(UpperFilterDriverResolution),
}

unsafe fn resolve_upper_filter_drivers(instance_id: &str)
    -> UpperFilterDriverResolutionProgress {
    let plan = match config_manager_query_upper_filter_launch_plan(instance_id)
        .map_err(nt_status::NtStatus) {
        Ok(Some(plan)) => plan,
        Ok(None) => return UpperFilterDriverResolutionProgress::Done(
            match config_manager_query_upper_filter_launch_plan(instance_id)
                .map_err(nt_status::NtStatus) {
                Ok(None) => Ok((None, Vec::new())),
                Ok(Some(_)) => Err(nt_status::NtStatus::DEVICE_NOT_READY),
                Err(status) => Err(status),
            }),
        Err(status) => return UpperFilterDriverResolutionProgress::Done(Err(status)),
    };
    let mut driver_ids = Vec::new();
    if driver_ids.try_reserve_exact(plan.bindings.len()).is_err() {
        return UpperFilterDriverResolutionProgress::Done(
            Err(nt_status::NtStatus::INSUFFICIENT_RESOURCES));
    }
    UpperFilterDriverResolution {
        plan, driver_ids, next_binding: 0, pending: None, fenced_result: None,
    }.drive(instance_id)
}

impl UpperFilterDriverResolution {
    unsafe fn current(&self, instance_id: &str) -> Result<(), nt_status::NtStatus> {
        if config_manager_query_upper_filter_launch_plan(instance_id)
            .map_err(nt_status::NtStatus)?
            .is_some_and(|current| current.selects_same_filters(&self.plan)) {
            Ok(())
        } else {
            Err(nt_status::NtStatus::DEVICE_NOT_READY)
        }
    }

    unsafe fn drive(mut self, instance_id: &str) -> UpperFilterDriverResolutionProgress {
        if self.fenced_result.is_some() {
            return UpperFilterDriverResolutionProgress::Pending(self);
        }
        while self.next_binding < self.plan.bindings.len() {
            let binding = &self.plan.bindings[self.next_binding];
            let loaded_id = if let Some(pending) = self.pending.take() {
                match pending.poll() {
                    driver_launch::DriverOperationProgress::Pending(pending) => {
                        self.pending = Some(pending);
                        return UpperFilterDriverResolutionProgress::Pending(self);
                    }
                    driver_launch::DriverOperationProgress::LoadDone(Ok(loaded)) =>
                        Some(loaded.driver_id),
                    driver_launch::DriverOperationProgress::LoadDone(Err(status)) => {
                        return UpperFilterDriverResolutionProgress::Done(Err(status));
                    }
                    driver_launch::DriverOperationProgress::UnloadDone(result) => {
                        self.fenced_result = Some(result);
                        print_str(b"[pnp-upper-filter] mismatched load outcome retained\n");
                        return UpperFilterDriverResolutionProgress::Pending(self);
                    }
                }
            } else if let Some((driver_id, _)) =
                driver_launch::loaded_driver_pnp_start_context(&binding.driver_object_path) {
                Some(driver_id)
            } else {
                if driver_launch::driver_id_by_name(&binding.driver_object_path).is_some() {
                    return UpperFilterDriverResolutionProgress::Done(
                        Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST));
                }
                // DriverEntry is irreversible. Recheck the entire ordered policy before entry.
                if let Err(status) = self.current(instance_id) {
                    return UpperFilterDriverResolutionProgress::Done(Err(status));
                }
                let Some(image_path) = registry_ascii_path(&binding.image_path) else {
                    return UpperFilterDriverResolutionProgress::Done(
                        Err(nt_status::NtStatus::INVALID_PARAMETER));
                };
                // The filters of a setup class were read ahead. One that only this device names
                // still has to be read from the volume.
                match driver_launch::hosted_driver_image_fetch::admit_driver(&image_path) {
                    Ok(()) => {}
                    Err(driver_launch::hosted_driver_image_fetch::STATUS_RETRY) =>
                        return UpperFilterDriverResolutionProgress::Pending(self),
                    Err(status) => return UpperFilterDriverResolutionProgress::Done(
                        Err(nt_status::NtStatus(status as i32))),
                }
                let Some(fs) = crate::fs_loader::exec_fs() else {
                    return UpperFilterDriverResolutionProgress::Done(
                        Err(nt_status::NtStatus::DEVICE_NOT_READY));
                };
                let load = driver_launch::begin_load_driver(
                    &fs, &image_path, driver_launch::DriverClass::Device, &binding.service_name,
                    &binding.driver_object_path, initial_system_driver_caller(),
                );
                // The load copied what it needs before it entered the driver.
                driver_launch::hosted_driver_image_fetch::discard(&image_path);
                match driver_launch::PendingDriverOperation::try_load(load) {
                    Ok(pending) => {
                        self.pending = Some(pending);
                        return UpperFilterDriverResolutionProgress::Pending(self);
                    }
                    Err(result) => match result {
                        Ok(loaded) => Some(loaded.driver_id),
                        Err(status) => return UpperFilterDriverResolutionProgress::Done(Err(status)),
                    },
                }
            };
            // A retained load returns only status. Recover the driver ID from its canonical slot.
            if let Err(status) = self.current(instance_id) {
                return UpperFilterDriverResolutionProgress::Done(Err(status));
            }
            let Some((driver_id, _)) = driver_launch::loaded_driver_pnp_start_context(
                &binding.driver_object_path) else {
                return UpperFilterDriverResolutionProgress::Done(
                    Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST));
            };
            if loaded_id.is_some_and(|loaded_id| loaded_id != driver_id)
                || driver_launch::driver_add_device(driver_id) == 0 {
                return UpperFilterDriverResolutionProgress::Done(
                    Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST));
            }
            self.driver_ids.push(driver_id);
            self.next_binding += 1;
        }
        if let Err(status) = self.current(instance_id) {
            return UpperFilterDriverResolutionProgress::Done(Err(status));
        }
        for (binding, driver_id) in self.plan.bindings.iter().zip(&self.driver_ids) {
            print_str(b"[pnp-upper-filter] devnode=");
            print_str(instance_id.as_bytes());
            print_str(b" generation=");
            print_u64(self.plan.mount_generation);
            print_str(b" service=");
            print_str(binding.service_name.as_bytes());
            print_str(b" driver-id=");
            print_u64(*driver_id);
            print_str(b" object=");
            print_str(binding.driver_object_path.as_bytes());
            print_str(b"\n");
        }
        UpperFilterDriverResolutionProgress::Done(
            Ok((Some(self.plan), self.driver_ids)))
    }
}

unsafe fn start_one_devnode<H, C>(
    driver_id: u64,
    service_name: &str,
    class_guid: Option<&str>,
    devnode: HostedPnpDevnodeStart<'_, H, C>,
    require_accepted_bus_pdo: bool,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress
where
    H: AsRef<str>,
    C: AsRef<str>,
{
    let bus_pdo = driver_launch::hosted_bus_reported_device_id(devnode.instance_id);
    let relation_pending = (bus_pdo.is_none() && driver_launch::hosted_bus_relation_pending())
        || driver_launch::hosted_relation_cm_writer_pending();
    if relation_pending || (require_accepted_bus_pdo && bus_pdo.is_none()) {
        return HostedPnpDevnodeProgress::BusRelationPending { require_accepted_bus_pdo };
    }
    let prepared = match prepare_current_hosted_devnode(
        bus_pdo,
        require_accepted_bus_pdo,
        devnode.instance_id,
        devnode.hardware_ids,
    ) {
        Ok(prepared) => prepared,
        Err(status) => {
            driver_launch::trace_hosted_bus_resource_refusal(
                b"prepare", devnode.instance_id, bus_pdo.unwrap_or(0), status,
            );
            record_terminal_start_failure(report, status);
            print_resource_preparation_failure(
                options.trace,
                service_name,
                devnode.instance_id,
                status,
            );
            return HostedPnpDevnodeProgress::Terminal {
                device_id: 0,
                status,
                receipt: None,
            };
        }
    };
    let PreparedHostedDevnode {
        pdo_description,
        resource_plan,
    } = prepared;
    if bus_pdo.is_none()
        && matches!(&resource_plan, PreparedHostedResourcePlan::None)
        && !nt_root_bus::is_root_enumerated_instance(devnode.instance_id)
    {
        // A persisted bus child may be listed before its bus driver reports the new PDO.
        // Retain this START owner instead of registering a competing root PDO.
        return HostedPnpDevnodeProgress::BusRelationPending { require_accepted_bus_pdo: true };
    }
    match resource_plan.interrupt_route_admission() {
        crate::hosted_pci_topology::HostedPciInterruptRouteAdmission::Current => {}
        crate::hosted_pci_topology::HostedPciInterruptRouteAdmission::Pending => {
            return await_admission(
                resource_plan, service_name, devnode.instance_id, options, report,
            );
        }
        crate::hosted_pci_topology::HostedPciInterruptRouteAdmission::Blocked(status) => {
            let status = resource_plan
                .release_context_lease()
                .err()
                .unwrap_or(status);
            driver_launch::trace_hosted_bus_resource_refusal(
                b"interrupt-route", devnode.instance_id, bus_pdo.unwrap_or(0), status,
            );
            report.attempted += 1;
            record_terminal_start_failure(report, status);
            print_resource_preparation_failure(
                options.trace,
                service_name,
                devnode.instance_id,
                status,
            );
            return HostedPnpDevnodeProgress::Terminal {
                device_id: 0,
                status,
                receipt: None,
            };
        }
    }
    if let Some(pdo_device_id) = bus_pdo {
        let (raw_boot_resources, resource_requirements) = resource_plan.native_property_blobs();
        if let Err(status) = driver_launch::validate_hosted_bus_pdo_resource_properties(
            devnode.instance_id,
            pdo_device_id,
            raw_boot_resources,
            resource_requirements,
        ) {
            let status = resource_plan
                .release_context_lease()
                .err()
                .unwrap_or(status);
            driver_launch::trace_hosted_bus_resource_refusal(
                b"property-match", devnode.instance_id, pdo_device_id, status,
            );
            report.attempted += 1;
            record_terminal_start_failure(report, status);
            print_resource_preparation_failure(
                options.trace,
                service_name,
                devnode.instance_id,
                status,
            );
            return HostedPnpDevnodeProgress::Terminal {
                device_id: 0,
                status,
                receipt: None,
            };
        }
    }
    let existing_stack = bus_pdo.and_then(|_| {
        driver_launch::hosted_function_device_id_for_instance(devnode.instance_id, driver_id).ok()
    });
    if !options.reuse_existing_stack && existing_stack.is_none() {
        if let Some(pdo_device_id) = bus_pdo {
            match driver_launch::hosted_bus_pdo_attach_admission(
                devnode.instance_id,
                pdo_device_id,
            ) {
                Ok(()) => {}
                Err(nt_status::NtStatus::DEVICE_BUSY) => {
                    return await_admission(
                        resource_plan, service_name, devnode.instance_id, options, report,
                    );
                }
                Err(status) => {
                    let status = resource_plan
                        .release_context_lease()
                        .err()
                        .unwrap_or(status);
                    report.attempted += 1;
                    record_terminal_start_failure(report, status);
                    print_resource_preparation_failure(
                        options.trace,
                        service_name,
                        devnode.instance_id,
                        status,
                    );
                    return HostedPnpDevnodeProgress::Terminal {
                        device_id: 0,
                        status,
                        receipt: None,
                    };
                }
            }
        }
    }
    // Reserve the storage a pending AddDevice keeps its child's refusal in, before entering it.
    let refusal = match AddDeviceRefusalSlot::reserve() {
        Ok(refusal) => refusal,
        Err(status) => {
            let status = resource_plan.release_context_lease().err().unwrap_or(status);
            report.attempted += 1;
            record_terminal_start_failure(report, status);
            print_resource_preparation_failure(
                options.trace, service_name, devnode.instance_id, status,
            );
            return HostedPnpDevnodeProgress::Terminal { device_id: 0, status, receipt: None };
        }
    };
    let reused_stack = options.reuse_existing_stack || existing_stack.is_some();
    let add_device = if options.reuse_existing_stack {
        Ok(driver_launch::HostedAddDeviceProgress::Completed(
            driver_launch::hosted_function_device_id_for_instance(devnode.instance_id, driver_id)))
    } else if let Some(device_id) = existing_stack {
        Ok(driver_launch::HostedAddDeviceProgress::Completed(Ok(device_id)))
    } else {
        match bus_pdo {
            Some(pdo_device_id) => driver_launch::call_add_device_for_bus_pdo_progress(
                driver_id,
                class_guid,
                devnode.driver_key,
                devnode.linkage_export,
                devnode.instance_id,
                pdo_device_id,
            ),
            None => match pdo_description {
                Some(pdo_description) => driver_launch::call_add_device_for_driver_progress(
                    driver_id,
                    class_guid,
                    devnode.driver_key,
                    devnode.linkage_export,
                    devnode.instance_id,
                    devnode.hardware_ids,
                    devnode.compatible_ids,
                    pdo_description,
                ),
                None => Ok(driver_launch::HostedAddDeviceProgress::Completed(
                    Err(nt_status::NtStatus::INVALID_DEVICE_REQUEST))),
            },
        }
    };
    let Ok(add_device) = add_device else {
        return await_admission(
            resource_plan, service_name, devnode.instance_id, options, report,
        );
    };
    report.attempted += 1;
    match add_device {
        driver_launch::HostedAddDeviceProgress::Completed(result) =>
            finish_add_device_for_devnode(result, resource_plan, reused_stack,
                service_name, devnode.instance_id, options, report),
        driver_launch::HostedAddDeviceProgress::ChildWorkYield(continuation) =>
            HostedPnpDevnodeProgress::AddDevicePending {
                resource_plan, continuation, blocked: false, refusal,
            },
        driver_launch::HostedAddDeviceProgress::RetainedRefusal(continuation) => {
            let blocked = !continuation.retry_without_new_child();
            HostedPnpDevnodeProgress::AddDevicePending {
                resource_plan, continuation, blocked, refusal,
            }
        }
    }
}

/// Nothing entered a driver for this devnode, and what it needs is in use. It keeps its place in
/// the batch and prepares its resources again on the next drive.
unsafe fn await_admission(
    resource_plan: PreparedHostedResourcePlan,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    match resource_plan.release_context_lease() {
        Ok(()) => HostedPnpDevnodeProgress::ResourceAdmissionPending,
        Err(status) => {
            report.attempted += 1;
            record_terminal_start_failure(report, status);
            print_resource_preparation_failure(options.trace, service_name, instance_id, status);
            HostedPnpDevnodeProgress::Terminal { device_id: 0, status, receipt: None }
        }
    }
}

/// Continue only after native AddDevice returned. The batch owns the same resource plan across
/// a child yield; neither the preparation count nor the AddDevice ReplyRequest is replayed.
unsafe fn finish_add_device_for_devnode(
    add_device: Result<u64, nt_status::NtStatus>,
    resource_plan: PreparedHostedResourcePlan,
    reused_stack: bool,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    match add_device {
        Ok(device_id) => {
            if !reused_stack {
                report.add_device = true;
                report.add_device_count += 1;
                print_add_device_success(
                    options.trace,
                    service_name,
                    instance_id,
                    device_id,
                );
            }
            finish_upper_filter_driver_resolution(
                resolve_upper_filter_drivers(instance_id), device_id, resource_plan,
                service_name, instance_id, options, report,
            )
        }
        Err(status) => {
            let status = resource_plan
                .release_context_lease()
                .err()
                .unwrap_or(status);
            record_terminal_start_failure(report, status);
            print_add_device_failure(options.trace, service_name, instance_id, status);
            HostedPnpDevnodeProgress::Terminal {
                device_id: 0,
                status,
                receipt: None,
            }
        }
    }
}

/// Continue after every ordered upper-filter DriverEntry has settled. A retained load keeps the
/// function FDO and its resource lease with the batch; only the final result can enter the
/// filter AddDevice path.
unsafe fn finish_upper_filter_driver_resolution(
    resolution: UpperFilterDriverResolutionProgress,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    let (filter_plan, upper_filter_driver_ids) = match resolution {
        UpperFilterDriverResolutionProgress::Pending(resolution) => {
            return HostedPnpDevnodeProgress::UpperFilterLoadPending {
                device_id, resource_plan, filters: UpperFilterLoad::Loading(resolution),
            };
        }
        UpperFilterDriverResolutionProgress::Done(Ok(plan)) => plan,
        UpperFilterDriverResolutionProgress::Done(Err(status)) => {
            print_str(b"[pnp-upper-filter] resolve failed status=0x");
            print_hex(status.raw() as u32);
            print_str(b" devnode=");
            print_str(instance_id.as_bytes());
            print_str(b"\n");
            return finish_filter_failure(
                device_id, resource_plan, service_name, instance_id, options, status, report,
            );
        }
    };
    // The completed plan may wait for a later flat-root AddDevice turn. Revalidate the full
    // ordered snapshot at the actual attachment boundary, including the no-filter case.
    let current_plan = config_manager_query_upper_filter_launch_plan(instance_id)
        .map_err(nt_status::NtStatus);
    let unchanged = match (&current_plan, &filter_plan) {
        (Ok(Some(current)), Some(plan)) => current.selects_same_filters(plan),
        (Ok(None), None) => true,
        _ => false,
    };
    if !unchanged {
        return finish_filter_failure(
            device_id, resource_plan, service_name, instance_id, options,
            current_plan.err().unwrap_or(nt_status::NtStatus::DEVICE_NOT_READY), report,
        );
    }
    if driver_launch::upper_filter_busy(&upper_filter_driver_ids) {
        // A filter is inside an earlier call, for example for another disk. Its AddDevice waits
        // for that call as it would for the driver's lane; the devnode has not failed (#1314).
        return HostedPnpDevnodeProgress::UpperFilterLoadPending {
            device_id, resource_plan,
            filters: UpperFilterLoad::Loaded((filter_plan, upper_filter_driver_ids)),
        };
    }
    let filter_generation = filter_plan.as_ref().map_or(0, |plan| plan.mount_generation);
    // Reserve the filter AddDevice's refusal storage before entering it (#758).
    let refusal = match AddDeviceRefusalSlot::reserve() {
        Ok(refusal) => refusal,
        Err(status) => return finish_filter_failure(
            device_id, resource_plan, service_name, instance_id, options, status, report,
        ),
    };
    let upper_filter = driver_launch::attach_hosted_class_upper_filters_progress(
        instance_id, device_id, filter_generation, &upper_filter_driver_ids,
    );
    finish_upper_filter_progress(upper_filter, device_id, resource_plan, refusal,
        service_name, instance_id, options, report)
}

/// Function AddDevice has already returned. Keep the original resource plan at the same Ready
/// cursor while an entered class filter and its selected child settle at the flat root.
unsafe fn finish_upper_filter_progress(
    progress: driver_launch::UpperFilterAttachProgress,
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    refusal: AddDeviceRefusalSlot,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    match progress {
        driver_launch::UpperFilterAttachProgress::Completed(Ok(())) =>
            filter_attached_devnode(device_id, resource_plan, service_name,
                instance_id, options, report),
        driver_launch::UpperFilterAttachProgress::Completed(Err(status)) => {
            print_str(b"[pnp-upper-filter] AddDevice failed status=0x");
            print_hex(status.raw() as u32);
            print_str(b" devnode=");
            print_str(instance_id.as_bytes());
            print_str(b"\n");
            finish_filter_failure(device_id, resource_plan, service_name,
                instance_id, options, status, report)
        }
        driver_launch::UpperFilterAttachProgress::ChildWorkYield(continuation) =>
            HostedPnpDevnodeProgress::UpperFilterPending {
                device_id, resource_plan, continuation, blocked: false, refusal,
            },
        driver_launch::UpperFilterAttachProgress::RetainedRefusal(continuation) => {
            let blocked = !continuation.retry_without_new_child();
            HostedPnpDevnodeProgress::UpperFilterPending {
                device_id, resource_plan, continuation, blocked, refusal,
            }
        }
    }
}

/// Continue FILTER for the already attached stack. AdmissionPending retains this exact FDO and
/// context lease; a later drive retries only FILTER, never native AddDevice or upper filters.
unsafe fn filter_attached_devnode(
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    if let PreparedHostedResourcePlan::AcceptedBusNoResources { provider, child } = &resource_plan {
        if let Err(status) = driver_launch::validate_hosted_accepted_unidentified_bus_no_resources(
            instance_id, device_id, *provider, *child,
        ) {
            return finish_filter_failure(
                device_id, resource_plan, service_name, instance_id, options, status, report,
            );
        }
    }
    if driver_launch::hosted_filter_resource_admission_pending() {
        return HostedPnpDevnodeProgress::FilterAdmissionPending { device_id, resource_plan };
    }
    if let PreparedHostedResourcePlan::AcpiChildNoResources { provider, child } = &resource_plan {
        if let Err(status) = driver_launch::validate_hosted_accepted_acpi_no_resources(
            instance_id, device_id, *provider, *child,
        ) {
            return finish_filter_failure(
                device_id, resource_plan, service_name, instance_id, options, status, report,
            );
        }
    }
    if let PreparedHostedResourcePlan::PciNoResources { provider, child, device } = &resource_plan {
        if let Err(status) = driver_launch::validate_hosted_accepted_pci_no_resources(
            instance_id, device_id, *provider, *child, device,
        ) {
            return finish_filter_failure(
                device_id, resource_plan, service_name, instance_id, options, status, report,
            );
        }
    }
    let filter_outcome = match resource_plan.native_property_blobs().1 {
        Some(requirements) => driver_launch::filter_hosted_device_resource_requirements(
            device_id,
            requirements,
        ),
        None => driver_launch::commit_hosted_no_resource_requirements(device_id).map(|()| {
            driver_launch::HostedFilterRequirementsOutcome::Filtered {
                requirements: Vec::new(),
            }
        }),
    };
    match filter_outcome {
        Ok(driver_launch::HostedFilterRequirementsOutcome::AdmissionPending) => {
            HostedPnpDevnodeProgress::FilterAdmissionPending { device_id, resource_plan }
        }
        Ok(driver_launch::HostedFilterRequirementsOutcome::Filtered { requirements }) => {
            start_filtered_devnode(
                device_id,
                resource_plan,
                requirements,
                service_name,
                instance_id,
                options,
                report,
            )
        }
        Ok(driver_launch::HostedFilterRequirementsOutcome::Failed(status)) | Err(status) => {
            finish_filter_failure(
                device_id,
                resource_plan,
                service_name,
                instance_id,
                options,
                status,
                report,
            )
        }
        Ok(driver_launch::HostedFilterRequirementsOutcome::Pending { irp_id }) => {
            HostedPnpDevnodeProgress::FilterPending { device_id, irp_id, resource_plan }
        }
        Ok(driver_launch::HostedFilterRequirementsOutcome::Indeterminate {
            irp_id,
            transport_status,
        }) => HostedPnpDevnodeProgress::FilterOwnershipLost {
            device_id,
            irp_id,
            resource_plan,
            transport_status,
        },
    }
}

unsafe fn finish_filter_failure(
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    status: nt_status::NtStatus,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    let original_status = status;
    let rollback_status = driver_launch::rollback_hosted_device_start(device_id).err();
    let status = rollback_status.unwrap_or(status);
    let lease_status = resource_plan.release_context_lease().err();
    let status = lease_status.unwrap_or(status);
    static FILTER_FAILURE_DIAGNOSTIC_COUNT: core::sync::atomic::AtomicU64 =
        core::sync::atomic::AtomicU64::new(0);
    if FILTER_FAILURE_DIAGNOSTIC_COUNT.fetch_add(1, core::sync::atomic::Ordering::Relaxed) < 8 {
        print_str(b"[hosted-filter-failure] device/original/rollback/lease/final=");
        print_u64(device_id);
        for diagnostic_status in [
            Some(original_status), rollback_status, lease_status, Some(status),
        ] {
            print_str(b"/0x");
            print_hex(diagnostic_status.unwrap_or(nt_status::NtStatus::SUCCESS).raw() as u32);
        }
        print_str(b" devnode=");
        print_str(instance_id.as_bytes());
        print_str(b"\n");
    }
    record_terminal_start_failure(report, status);
    print_resource_grant_failure(options.trace, service_name, instance_id, status);
    HostedPnpDevnodeProgress::Terminal {
        device_id: 0,
        status,
        receipt: None,
    }
}

unsafe fn start_filtered_devnode(
    device_id: u64,
    resource_plan: PreparedHostedResourcePlan,
    filtered_resource_requirements: Vec<u8>,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    report: &mut HostedPnpStartReport,
) -> HostedPnpDevnodeProgress {
    if start_waits_for_parked_turn() || driver_launch::pnp_library_busy(device_id) {
        return HostedPnpDevnodeProgress::GrantAdmissionPending {
            device_id,
            resource_plan,
            filtered_requirements: filtered_resource_requirements,
        };
    }
    if let PreparedHostedResourcePlan::AcceptedBusNoResources { provider, child } = &resource_plan {
        if let Err(status) = driver_launch::validate_hosted_accepted_unidentified_bus_no_resources(
            instance_id, device_id, *provider, *child,
        ) {
            return finish_filter_failure(
                device_id, resource_plan, service_name, instance_id, options, status, report,
            );
        }
    }
    match resource_plan.grant_admission() {
        crate::boot_storage_dma_handoff::ControllerGrantAdmission::Current => {}
        crate::boot_storage_dma_handoff::ControllerGrantAdmission::Pending => {
            return HostedPnpDevnodeProgress::GrantAdmissionPending {
                device_id,
                resource_plan,
                filtered_requirements: filtered_resource_requirements,
            };
        }
        crate::boot_storage_dma_handoff::ControllerGrantAdmission::Blocked(status) => {
            return HostedPnpDevnodeProgress::GrantAdmissionBlocked {
                device_id,
                resource_plan,
                filtered_requirements: filtered_resource_requirements,
                status,
            };
        }
    }
    let start_status = match grant_prepared_hosted_devnode_resources(
        device_id,
        resource_plan,
        filtered_resource_requirements,
    ) {
        Ok(Some(grant)) => {
            print_hosted_devnode_grant(service_name.as_bytes(), instance_id.as_bytes(), &grant);
            match driver_launch::commit_hosted_device_resource_assignment(
                device_id,
                &grant.raw_resource_list,
                &grant.translated_resource_list,
            ) {
                Ok(()) => canonical_start_status(
                    device_id,
                    &grant.raw_resource_list,
                    &grant.translated_resource_list,
                    grant.bus_owned_root_proof,
                ),
                Err(status) => {
                    trace_canonical_start_failure(b"assignment", device_id, status);
                    CanonicalStartDisposition::Terminal {
                        status: rollback_pre_dispatch_start(device_id, status),
                        waited: false,
                        receipt: None,
                    }
                }
            }
        }
        Ok(None) => {
            match driver_launch::commit_hosted_device_resource_assignment(device_id, &[], &[]) {
                Ok(()) => canonical_start_status(device_id, &[], &[], None),
                Err(status) => {
                    trace_canonical_start_failure(b"empty-assignment", device_id, status);
                    CanonicalStartDisposition::Terminal {
                        status: rollback_pre_dispatch_start(device_id, status),
                        waited: false,
                        receipt: None,
                    }
                }
            }
        }
        Err(status) => {
            trace_canonical_start_failure(b"grant", device_id, status);
            let status = rollback_pre_dispatch_start(device_id, status);
            print_resource_grant_failure(options.trace, service_name, instance_id, status);
            CanonicalStartDisposition::Terminal {
                status,
                waited: false,
                receipt: None,
            }
        }
    };
    match start_status {
        CanonicalStartDisposition::Terminal {
            status,
            waited,
            receipt,
        } => {
            finish_started_devnode(
                device_id,
                service_name,
                instance_id,
                options,
                status,
                waited,
                report,
            );
            HostedPnpDevnodeProgress::Terminal {
                device_id: status.is_success().then_some(device_id).unwrap_or(0),
                status,
                receipt,
            }
        }
        CanonicalStartDisposition::OwnershipLost {
            irp_id,
            transport_status,
            receipt,
            observed_driver_pending,
        } => {
            record_start_indeterminate(report, transport_status, observed_driver_pending);
            print_start_indeterminate(options.trace, service_name, instance_id, transport_status);
            HostedPnpDevnodeProgress::OwnershipLost {
                irp_id,
                transport_status,
                receipt,
            }
        }
        CanonicalStartDisposition::Pending {
            irp_id,
            driver_pending,
        } => {
            report.pending += 1;
            report.pending_observed += driver_pending as u64;
            print_start_pending(options.trace, service_name, instance_id);
            HostedPnpDevnodeProgress::Pending { device_id, irp_id }
        }
    }
}

enum CanonicalStartDisposition {
    Terminal {
        status: nt_status::NtStatus,
        waited: bool,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    },
    Pending {
        irp_id: u64,
        driver_pending: bool,
    },
    OwnershipLost {
        irp_id: u64,
        transport_status: nt_status::NtStatus,
        observed_driver_pending: bool,
        receipt: Option<nt_pnp_manager::StartDeviceLifecycleReceipt>,
    },
}

unsafe fn canonical_start_status(
    device_id: u64,
    raw_resource_list: &[u8],
    translated_resource_list: &[u8],
    bus_owned_root_proof: Option<driver_launch::HostedBusOwnedRootPublicationProof>,
) -> CanonicalStartDisposition {
    match driver_launch::start_hosted_device_canonical(
        device_id,
        raw_resource_list,
        translated_resource_list,
        bus_owned_root_proof,
    ) {
        Ok(driver_launch::HostedPnpStartOutcome::Started { receipt }) => {
            CanonicalStartDisposition::Terminal {
                status: nt_status::NtStatus::SUCCESS,
                waited: false,
                receipt: Some(receipt),
            }
        }
        Ok(driver_launch::HostedPnpStartOutcome::Failed { status, receipt }) => {
            trace_canonical_start_failure(b"driver-returned", device_id, status);
            CanonicalStartDisposition::Terminal {
                status,
                waited: false,
                receipt: Some(receipt),
            }
        }
        Ok(driver_launch::HostedPnpStartOutcome::Pending { irp_id }) => {
            observe_canonical_start(irp_id, true, true)
        }
        Ok(driver_launch::HostedPnpStartOutcome::Indeterminate {
            irp_id,
            transport_status,
        }) => CanonicalStartDisposition::OwnershipLost {
            irp_id,
            transport_status,
            observed_driver_pending: false,
            receipt: None,
        },
        Ok(driver_launch::HostedPnpStartOutcome::RepairRequired { irp_id, .. }) => {
            observe_canonical_start(irp_id, false, true)
        }
        Err(failure) if failure.rollback_safe => {
            trace_canonical_start_failure(b"pre-dispatch", device_id, failure.status);
            CanonicalStartDisposition::Terminal {
                status: rollback_pre_dispatch_start(device_id, failure.status),
                waited: false,
                receipt: None,
            }
        }
        Err(failure) => {
            trace_canonical_start_failure(b"unretired-owner", device_id, failure.status);
            CanonicalStartDisposition::Terminal {
                status: failure.status,
                waited: false,
                receipt: None,
            }
        }
    }
}

fn trace_canonical_start_failure(stage: &[u8], device_id: u64, status: nt_status::NtStatus) {
    print_str(b"[canonical-start-failure] stage=");
    print_str(stage);
    print_str(b" device=");
    print_u64(device_id);
    print_str(b" status=0x");
    print_hex(status.raw() as u32);
    print_str(b"\n");
}

unsafe fn observe_canonical_start(
    irp_id: u64,
    driver_pending: bool,
    pump_before_observe: bool,
) -> CanonicalStartDisposition {
    if pump_before_observe {
        let _ = driver_launch::pump_hosted_io_completions();
    }
    match driver_launch::observe_hosted_pnp_start(irp_id) {
        Ok(driver_launch::HostedPnpStartObservation::NotEntered { status, device_id }) => {
            CanonicalStartDisposition::Terminal {
                status: rollback_pre_dispatch_start(device_id, status),
                waited: driver_pending,
                receipt: None,
            }
        }
        Ok(driver_launch::HostedPnpStartObservation::Terminal {
            driver_status,
            receipt,
        }) => CanonicalStartDisposition::Terminal {
            status: driver_status,
            waited: driver_pending,
            receipt: Some(receipt),
        },
        Ok(driver_launch::HostedPnpStartObservation::Indeterminate {
            transport_status,
            receipt,
        }) => CanonicalStartDisposition::OwnershipLost {
            irp_id,
            transport_status,
            observed_driver_pending: driver_pending,
            receipt,
        },
        Ok(driver_launch::HostedPnpStartObservation::AwaitingCompletion) => {
            CanonicalStartDisposition::Pending {
                irp_id,
                driver_pending,
            }
        }
        Err(transport_status) => CanonicalStartDisposition::OwnershipLost {
            irp_id,
            transport_status,
            observed_driver_pending: driver_pending,
            receipt: None,
        },
    }
}

unsafe fn rollback_pre_dispatch_start(
    device_id: u64,
    original_status: nt_status::NtStatus,
) -> nt_status::NtStatus {
    if let Err(status) = driver_launch::rollback_hosted_device_start(device_id) {
        trace_canonical_start_failure(b"rollback", device_id, status);
        return status;
    }
    original_status
}

unsafe fn grant_prepared_hosted_devnode_resources(
    device_id: u64,
    plan: PreparedHostedResourcePlan,
    filtered_resource_requirements: Vec<u8>,
) -> Result<Option<HostedDevnodeGrant>, nt_status::NtStatus> {
    grant_hosted_devnode_resources(device_id, plan, filtered_resource_requirements)
}

fn remember_error(report: &mut HostedPnpStartReport, status: nt_status::NtStatus) {
    if report.first_error == 0 {
        report.first_error = status.raw() as u32;
    }
}

fn record_terminal_start_failure(report: &mut HostedPnpStartReport, status: nt_status::NtStatus) {
    report.terminal += 1;
    report.failed += 1;
    remember_error(report, status);
}

fn record_start_indeterminate(
    report: &mut HostedPnpStartReport,
    transport_status: nt_status::NtStatus,
    observed_driver_pending: bool,
) {
    report.pending_observed += observed_driver_pending as u64;
    report.indeterminate += 1;
    if report.first_indeterminate == 0 {
        report.first_indeterminate = transport_status.raw() as u32;
    }
}

unsafe fn finish_started_devnode(
    device_id: u64,
    service_name: &str,
    instance_id: &str,
    options: HostedPnpStartOptions,
    status: nt_status::NtStatus,
    observed_driver_pending: bool,
    report: &mut HostedPnpStartReport,
) {
    report.terminal += 1;
    report.pending_observed += observed_driver_pending as u64;
    if status.is_success() {
        report.start_ok = true;
        report.started += 1;
    } else {
        driver_launch::fence_hosted_acpi_child_interrupt_for_device(device_id)
            .expect("failed START could not fence its accepted ACPI child IRQ claim");
        report.failed += 1;
        remember_error(report, status);
    }
    let status_raw = status.raw() as u32;
    print_start_status(options.trace, service_name, instance_id, status_raw);
    collect_hardware_evidence(
        device_id,
        options.trace,
        service_name,
        instance_id,
        status_raw,
        report,
    );
}

fn hosted_display_service_registry_path(service_name: &str) -> Option<Vec<u8>> {
    if service_name.is_empty() || !service_name.as_bytes().iter().all(|byte| byte.is_ascii()) {
        return None;
    }
    let prefix = b"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\";
    let suffix = b"\\Device0";
    let len = prefix
        .len()
        .checked_add(service_name.len())?
        .checked_add(suffix.len())?;
    let mut path = Vec::new();
    path.try_reserve_exact(len).ok()?;
    path.extend_from_slice(prefix);
    path.extend_from_slice(service_name.as_bytes());
    path.extend_from_slice(suffix);
    Some(path)
}

// Observation only: periodic census can run inside the native video callback, so it reads
// atomics instead of the mutable start batch or video route state. Stage 1 entered, 2 provider
// present, 3 VideoPort initialized, 4 route and registry path ready, 5 publish returned,
// 6 fresh CREATE deferred from a nested-only owner.
static VIDEO_ROUTE_ENTRIES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static VIDEO_ROUTE_EXITS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static VIDEO_ROUTE_DEVICE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static VIDEO_ROUTE_STAGE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

struct VideoRouteObservation;

impl VideoRouteObservation {
    fn enter(device_id: u64) -> Self {
        VIDEO_ROUTE_ENTRIES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        VIDEO_ROUTE_DEVICE.store(device_id, core::sync::atomic::Ordering::Relaxed);
        VIDEO_ROUTE_STAGE.store(1, core::sync::atomic::Ordering::Release);
        Self
    }
}

impl Drop for VideoRouteObservation {
    fn drop(&mut self) {
        VIDEO_ROUTE_EXITS.fetch_add(1, core::sync::atomic::Ordering::Release);
    }
}

pub(crate) fn print_hosted_video_route_census() {
    let entries = VIDEO_ROUTE_ENTRIES.load(core::sync::atomic::Ordering::Acquire);
    if entries == 0 { return; }
    print_str(b"[video-route-census] entries/exits/device/stage=");
    print_u64(entries);
    print_str(b"/");
    print_u64(VIDEO_ROUTE_EXITS.load(core::sync::atomic::Ordering::Acquire));
    print_str(b"/");
    print_u64(VIDEO_ROUTE_DEVICE.load(core::sync::atomic::Ordering::Acquire));
    print_str(b"/");
    print_u64(VIDEO_ROUTE_STAGE.load(core::sync::atomic::Ordering::Acquire));
    print_str(b"\n");
}

fn hosted_video_route_candidate(device_id: u64) -> bool {
    crate::current_win32k_provider_domain().is_some()
        && driver_launch::hosted_device_video_port_initialized(device_id)
}

unsafe fn try_publish_hosted_video_route(
    device_id: u64,
    service_name: &str,
    instance_id: &str,
    report: &mut HostedPnpStartReport,
) -> crate::video_device::VideoPublicationProgress {
    let _observation = VideoRouteObservation::enter(device_id);
    if crate::video_device::video_publication_pending_for(device_id) {
        let progress = crate::video_device::resume_hosted_video_device_route(device_id);
        record_video_route_publication(progress, device_id, service_name, instance_id, report);
        return progress;
    }
    // A new CREATE may park on a registry persistence wait. Leave it with the
    // exact deferred video owner before any provider or projection effects if
    // this invocation would lose its ordinary root parked-dispatch capability.
    if !driver_launch::hosted_video_create_root_ready() {
        VIDEO_ROUTE_STAGE.store(6, core::sync::atomic::Ordering::Release);
        return crate::video_device::VideoPublicationProgress::Pending;
    }
    if crate::current_win32k_provider_domain().is_none() {
        return crate::video_device::VideoPublicationProgress::Failed;
    }
    VIDEO_ROUTE_STAGE.store(2, core::sync::atomic::Ordering::Release);
    if !driver_launch::hosted_device_video_port_initialized(device_id) {
        return crate::video_device::VideoPublicationProgress::Failed;
    }
    VIDEO_ROUTE_STAGE.store(3, core::sync::atomic::Ordering::Release);
    report.video_route_attempted_count += 1;
    let Some(_route) = driver_launch::hosted_video_route_info(device_id) else {
        remember_error(report, nt_status::NtStatus::INVALID_DEVICE_REQUEST);
        print_hosted_video_route_published(service_name, instance_id, device_id, false);
        return crate::video_device::VideoPublicationProgress::Failed;
    };
    let Some(service_registry_path) = hosted_display_service_registry_path(service_name) else {
        remember_error(report, nt_status::NtStatus::INVALID_PARAMETER);
        print_hosted_video_route_published(service_name, instance_id, device_id, false);
        return crate::video_device::VideoPublicationProgress::Failed;
    };
    VIDEO_ROUTE_STAGE.store(4, core::sync::atomic::Ordering::Release);
    let published = crate::video_device::publish_hosted_video_device_route(
        &crate::video_device::HostedVideoDeviceRegistration {
            device_id,
            service_registry_path: service_registry_path.as_slice(),
            allocate_projection: crate::win32k_subsystem::try_allocate_root_provider_pool_allocation,
        },
    );
    VIDEO_ROUTE_STAGE.store(5, core::sync::atomic::Ordering::Release);
    record_video_route_publication(published, device_id, service_name, instance_id, report);
    published
}

fn record_video_route_publication(
    progress: crate::video_device::VideoPublicationProgress,
    device_id: u64,
    service_name: &str,
    instance_id: &str,
    report: &mut HostedPnpStartReport,
) {
    if progress.is_waiting() {
        return;
    }
    let published = progress == crate::video_device::VideoPublicationProgress::Published;
    report.video_route_published |= published;
    if published {
        report.video_route_published_count += 1;
    } else {
        remember_error(report, nt_status::NtStatus::UNSUCCESSFUL);
    }
    print_hosted_video_route_published(service_name, instance_id, device_id, published);
}

fn collect_hardware_evidence(
    device_id: u64,
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    start_status_raw: u32,
    report: &mut HostedPnpStartReport,
) {
    if let Some(evidence) = driver_launch::hosted_hardware_evidence(device_id) {
        if evidence.resource_granted() {
            report.resource_granted = true;
            report.resource_granted_count += 1;
            report.mmio_mapped |= evidence.mmio_mapped();
            report.interrupt_connected |= evidence.interrupt_connected();
            report.interrupt_delivered |= evidence.interrupt_delivered();
            report.dpc_delivered |= evidence.dpc_delivered();
            report.dma_adapter |= evidence.dma_adapter_created();
            report.dma_common |= evidence.dma_common_allocated();
            report.io_port_out32 |= evidence.io_port_out32_serviced();
            report.root_started |= evidence.root_pdo_started;
            if evidence.mmio_mapped() {
                report.mmio_mapped_count += 1;
            }
            if evidence.interrupt_connected() {
                report.interrupt_connected_count += 1;
            }
            if evidence.interrupt_delivered() {
                report.interrupt_delivered_count += 1;
            }
            if evidence.dpc_delivered() {
                report.dpc_delivered_count += 1;
            }
            if evidence.dma_adapter_created() {
                report.dma_adapter_count += 1;
            }
            if evidence.dma_common_allocated() {
                report.dma_common_count += 1;
            }
            if evidence.io_port_out32_serviced() {
                report.io_port_out32_count += 1;
            }
            if evidence.root_pdo_started {
                report.root_started_count += 1;
            }
        }
        print_hardware_evidence(trace, service_name, instance_id, start_status_raw, evidence);
    }
}

fn print_add_device_success(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    device_id: u64,
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => b"[driver-launch] config PnP AddDevice service=",
        HostedPnpStartTrace::DemandStart => b"[driver-launch] demand AddDevice service=",
        HostedPnpStartTrace::BootService => b"[driver-launch] AddDevice service=",
    });
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b" device_id=");
    print_u64(device_id);
    print_str(b"\n");
}

fn print_add_device_failure(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    status: nt_status::NtStatus,
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => b"[driver-launch] config PnP AddDevice failed status=0x",
        HostedPnpStartTrace::DemandStart => b"[driver-launch] demand AddDevice failed status=0x",
        HostedPnpStartTrace::BootService => b"[driver-launch] AddDevice failed status=0x",
    });
    print_hex(status.raw() as u32);
    print_str(b" service=");
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b"\n");
}

fn print_resource_preparation_failure(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    status: nt_status::NtStatus,
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => {
            b"[driver-launch] config PnP bus resource publication failed status=0x"
        }
        HostedPnpStartTrace::DemandStart => {
            b"[driver-launch] demand bus resource publication failed status=0x"
        }
        HostedPnpStartTrace::BootService => {
            b"[driver-launch] bus resource publication failed status=0x"
        }
    });
    print_hex(status.raw() as u32);
    print_str(b" service=");
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b"\n");
}

fn print_hosted_video_route_published(
    service_name: &str,
    instance_id: &str,
    device_id: u64,
    published: bool,
) {
    print_str(b"[video-device] hosted route service=");
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b" device_id=");
    print_u64(device_id);
    print_str(b" published=");
    print_u64(published as u64);
    print_str(b"\n");
}

fn print_resource_grant_failure(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    status: nt_status::NtStatus,
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => {
            b"[driver-launch] config PnP resource grant failed status=0x"
        }
        HostedPnpStartTrace::DemandStart => {
            b"[driver-launch] demand resource grant failed status=0x"
        }
        HostedPnpStartTrace::BootService => b"[driver-launch] resource grant failed status=0x",
    });
    print_hex(status.raw() as u32);
    print_str(b" service=");
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b"\n");
}

fn print_start_status(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    status: u32,
) {
    if status == 0 {
        print_str(match trace {
            HostedPnpStartTrace::ConfigPnp => b"[driver-launch] config PnP StartDevice service=",
            HostedPnpStartTrace::DemandStart => b"[driver-launch] demand StartDevice service=",
            HostedPnpStartTrace::BootService => b"[driver-launch] StartDevice service=",
        });
    } else {
        print_str(match trace {
            HostedPnpStartTrace::ConfigPnp => {
                b"[driver-launch] config PnP StartDevice failed service="
            }
            HostedPnpStartTrace::DemandStart => {
                b"[driver-launch] demand StartDevice failed service="
            }
            HostedPnpStartTrace::BootService => b"[driver-launch] StartDevice failed service=",
        });
    }
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b" status=");
    print_hex(status);
    print_str(b"\n");
}

fn print_start_indeterminate(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    transport_status: nt_status::NtStatus,
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => {
            b"[driver-launch] config PnP StartDevice indeterminate service="
        }
        HostedPnpStartTrace::DemandStart => {
            b"[driver-launch] demand StartDevice indeterminate service="
        }
        HostedPnpStartTrace::BootService => b"[driver-launch] StartDevice indeterminate service=",
    });
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b" transport_status=");
    print_hex(transport_status.raw() as u32);
    print_str(b"\n");
}

fn print_start_pending(trace: HostedPnpStartTrace, service_name: &str, instance_id: &str) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => {
            b"[driver-launch] config PnP StartDevice pending service="
        }
        HostedPnpStartTrace::DemandStart => b"[driver-launch] demand StartDevice pending service=",
        HostedPnpStartTrace::BootService => b"[driver-launch] StartDevice pending service=",
    });
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b"\n");
}

fn print_hardware_evidence(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    start_status_raw: u32,
    evidence: driver_launch::HostedHardwareEvidence,
) {
    if trace == HostedPnpStartTrace::ConfigPnp {
        print_str(b"[driver-launch] config PnP evidence service=");
        print_str(service_name.as_bytes());
        print_str(b" devnode=");
        print_str(instance_id.as_bytes());
        print_str(b" start=");
        print_hex(start_status_raw);
        print_str(b" mmio=");
        print_u64(evidence.mmio_mapped() as u64);
        print_str(b" irq=");
        print_u64(evidence.interrupt_connected() as u64);
        print_str(b"/");
        print_u64(evidence.interrupt_delivered() as u64);
        print_str(b" dpc=");
        print_u64(evidence.dpc_delivered() as u64);
        print_str(b" dma=");
        print_u64(evidence.dma_adapter_created() as u64);
        print_str(b"/");
        print_u64(evidence.dma_common_allocated() as u64);
        print_str(b" io=");
        print_u64(evidence.io_port_out32_serviced() as u64);
        print_str(b" video=");
        print_u64(evidence.video_initialized as u64);
        print_str(b"/");
        print_u64(evidence.video_find_adapter_calls);
        print_str(b" root=");
        print_u64(evidence.root_pdo_started as u64);
        print_str(b"\n");
        return;
    }

    print_hardware_evidence_prefix(trace, service_name, instance_id, b"bus");
    print_str(b" start=");
    print_hex(start_status_raw);
    print_str(b" mmio=");
    print_u64(evidence.mmio_mapped() as u64);
    print_str(b" mmio_len=");
    print_u64(evidence.resource_mmio_len);
    print_str(b" mmio_map_len=");
    print_u64(evidence.resource_mmio_map_len);
    print_str(b" root_started=");
    print_u64(evidence.root_pdo_started as u64);
    print_str(b"\n");

    print_hardware_evidence_prefix(trace, service_name, instance_id, b"irq");
    print_str(b" int=");
    print_u64(evidence.interrupt_connected() as u64);
    print_str(b" int_ctx=");
    print_u64((evidence.interrupt_context != 0) as u64);
    print_str(b" int_delivered=");
    print_u64(evidence.interrupt_delivered() as u64);
    print_str(b" int_count=");
    print_u64(evidence.interrupt_deliveries);
    print_str(b" dpc=");
    print_u64(evidence.dpc_delivered() as u64);
    print_str(b" dpc_count=");
    print_u64(evidence.dpc_deliveries);
    print_str(b" dpc_drops=");
    print_u64(evidence.dpc_drops);
    print_str(b"\n");

    print_hardware_evidence_prefix(trace, service_name, instance_id, b"dma");
    print_str(b" dma_adapter=");
    print_u64(evidence.dma_adapter_created() as u64);
    print_str(b" dma_common=");
    print_u64(evidence.dma_common_allocated() as u64);
    print_str(b" dma_len=");
    print_u64(evidence.dma_common_len);
    print_str(b"\n");

    print_hardware_evidence_prefix(trace, service_name, instance_id, b"io");
    print_str(b" io_out32=");
    print_u64(evidence.io_port_out32_serviced() as u64);
    print_str(b" io_out32_count=");
    print_u64(evidence.io_port_out32_faults);
    print_str(b" io_cap=");
    print_u64(evidence.resource_io_port_cap);
    print_str(b"/");
    print_u64(evidence.resource_io_port_component_cap);
    print_str(b" io_in16=");
    print_u64(evidence.io_port_in16_calls);
    print_str(b"/");
    print_u64(evidence.io_port_in16_failures);
    print_str(b" io_out16=");
    print_u64(evidence.io_port_out16_calls);
    print_str(b"/");
    print_u64(evidence.io_port_out16_failures);
    print_str(b" io16_denied=");
    print_u64(evidence.io_port_in16_denied);
    print_str(b"/");
    print_u64(evidence.io_port_out16_denied);
    print_str(b" io16_last_status=");
    print_u64(evidence.io_port_last_in16_status);
    print_str(b"/");
    print_u64(evidence.io_port_last_out16_status);
    print_str(b" io16_last_port=0x");
    print_hex(evidence.io_port_last_in16_port as u32);
    print_str(b"/0x");
    print_hex(evidence.io_port_last_out16_port as u32);
    print_str(b" io16_last_value=0x");
    print_hex(evidence.io_port_last_in16_value as u32);
    print_str(b"/0x");
    print_hex(evidence.io_port_last_out16_value as u32);
    print_str(b"\n");

    print_hardware_evidence_prefix(trace, service_name, instance_id, b"video");
    print_str(b" video_init=");
    print_u64(evidence.video_initialized as u64);
    print_str(b" video_find=");
    print_u64(evidence.video_find_adapter_calls);
    print_str(b" video_find_status=0x");
    print_hex(evidence.video_find_adapter_status);
    print_str(b" video_again=");
    print_u64(evidence.video_find_adapter_again as u64);
    print_str(b" video_hwinit=");
    print_u64(evidence.video_hw_initialize_calls);
    print_str(b" video_hwinit_ok=");
    print_u64(evidence.video_hw_initialize_ok as u64);
    print_str(b" video_startio=");
    print_u64(evidence.video_hw_start_io_calls);
    print_str(b"\n");
}

fn print_hardware_evidence_prefix(
    trace: HostedPnpStartTrace,
    service_name: &str,
    instance_id: &str,
    group: &[u8],
) {
    print_str(match trace {
        HostedPnpStartTrace::ConfigPnp => b"[driver-launch] config PnP evidence service=",
        HostedPnpStartTrace::DemandStart => b"[driver-launch] demand hardware evidence service=",
        HostedPnpStartTrace::BootService => b"[driver-launch] hardware evidence service=",
    });
    print_str(service_name.as_bytes());
    print_str(b" devnode=");
    print_str(instance_id.as_bytes());
    print_str(b" group=");
    print_str(group);
}
