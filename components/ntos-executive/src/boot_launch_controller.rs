//! Ordered boot and live PnP driver admission. A retained DriverEntry keeps the exact cursor,
//! prepared START reservation, and provider-search decision until its true result arrives.

use crate::*;
use core::sync::atomic::{AtomicBool, Ordering};

static BOOT_LAUNCH_DRIVE_ACTIVE: AtomicBool = AtomicBool::new(false);

struct DriveGuard;
impl DriveGuard {
    fn enter() -> Option<Self> {
        (!BOOT_LAUNCH_DRIVE_ACTIVE.swap(true, Ordering::AcqRel)).then_some(Self)
    }
}
impl Drop for DriveGuard {
    fn drop(&mut self) { BOOT_LAUNCH_DRIVE_ACTIVE.store(false, Ordering::Release); }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    ProviderSearch,
    ProviderProof,
    SystemRemainder,
    LiveSystemPnp,
    LiveDemandPnp,
    Done,
}

struct EnteredLoad {
    spec: InlineDriverLaunchSpec,
    prepared: Option<PreparedBootDriverStart>,
    /// Reserved before DriverEntry so a later START row never needs post-effect allocation.
    row_storage: Option<alloc::boxed::Box<Option<PendingDriverStart>>>,
    target: BootDriverStartReportTarget,
    options: HostedPnpStartOptions,
}

enum LoadState {
    /// Published before DriverEntry; reentrant root work cannot advance this cursor.
    Entering(EnteredLoad),
    Pending(EnteredLoad, driver_launch::PendingDriverOperation),
    /// A post-DriverEntry START row refused its reserved generation. Keep the batch and full
    /// component proof without replaying DriverEntry or admitting a later service.
    UnpublishedStart(alloc::boxed::Box<Option<PendingDriverStart>>, driver_launch::DriverComponent),
    /// Core returned the wrong typed completion. Preserve the START owner and the observed
    /// result; no later service can pass this cursor or receive a made-up terminal status.
    Fenced(EnteredLoad, LoadFence),
}

enum LoadFence {
    TypedMismatch(Result<(), nt_status::NtStatus>),
    ReservationLost(nt_status::NtStatus),
    MissingPreparedRow(Option<driver_launch::DriverComponent>),
}

/// Allocate an empty row in durable heap storage before any native entry. Initializing the
/// large `Option<PendingDriverStart>` in place avoids a root-stack temporary.
pub(crate) fn reserve_pending_start_row(
) -> Option<alloc::boxed::Box<Option<PendingDriverStart>>> {
    let _durable = crate::allocator::enter_durable();
    let layout = core::alloc::Layout::new::<Option<PendingDriverStart>>();
    let pointer = unsafe { alloc::alloc::alloc(layout) };
    if pointer.is_null() { return None; }
    let pointer = pointer.cast::<Option<PendingDriverStart>>();
    unsafe {
        pointer.write(None);
        Some(alloc::boxed::Box::from_raw(pointer))
    }
}

pub(super) struct BootLaunchController {
    plans: [&'static InlineDriverLaunchPlan; 3],
    // This points to main's leaked, static ObjectClient. The root service alone drives this
    // controller; no proof borrow overlaps the normal object-client service path.
    object_client: *mut ObjectClient<ObChan<'static>>,
    phase: Phase,
    index: usize,
    load: Option<LoadState>,
    /// If a reentrant path displaced Entering after native entry, keep the exact returned
    /// load rather than dropping it or advancing a later service.
    orphaned_load: Option<driver_launch::DriverLoad>,
    provider: Option<(driver_launch::DriverComponent, InlinePlanString)>,
    provider_found: bool,
    proof_passed: u64,
}

impl BootLaunchController {
    pub(super) fn new(
        plans: [&'static InlineDriverLaunchPlan; 3],
        object_client: *mut ObjectClient<ObChan<'static>>,
    ) -> Self {
        Self {
            plans, object_client, phase: Phase::ProviderSearch, index: 0,
            load: None, orphaned_load: None, provider: None, provider_found: false,
            proof_passed: 0,
        }
    }

    pub(super) fn proof_passed(&self) -> u64 { self.proof_passed }
    pub(super) fn finished(&self) -> bool { self.phase == Phase::Done }
    pub(super) fn provider_found(&self) -> bool { self.provider_found }

    fn plan(&self) -> &'static InlineDriverLaunchPlan {
        match self.phase {
            Phase::ProviderSearch | Phase::ProviderProof | Phase::SystemRemainder => self.plans[0],
            Phase::LiveSystemPnp => self.plans[1],
            Phase::LiveDemandPnp => self.plans[2],
            Phase::Done => unreachable!("completed boot launch has no plan"),
        }
    }

    fn next_phase(&mut self) {
        self.phase = match self.phase {
            Phase::ProviderSearch => Phase::ProviderProof,
            Phase::ProviderProof => Phase::SystemRemainder,
            Phase::SystemRemainder => Phase::LiveSystemPnp,
            Phase::LiveSystemPnp => Phase::LiveDemandPnp,
            Phase::LiveDemandPnp => Phase::Done,
            Phase::Done => Phase::Done,
        };
        if !matches!(self.phase, Phase::ProviderProof | Phase::SystemRemainder) {
            self.index = 0;
        }
    }

    unsafe fn settle_load(
        &mut self,
        entered: EnteredLoad,
        result: Result<driver_launch::DriverComponent, nt_status::NtStatus>,
        pending: &mut nt_driver_start::PendingOperationTable<PendingDriverStart>,
    ) -> bool {
        let EnteredLoad { spec, prepared, row_storage, target, options } = entered;
        let dc = match result {
            Ok(dc) => dc,
            Err(status) => {
                if let Some(prepared) = prepared {
                    if pending.cancel(prepared.reservation).is_err() {
                        print_str(b"[driver-launch] boot START reservation lost; owner fenced\n");
                        self.load = Some(LoadState::Fenced(EnteredLoad {
                            spec, prepared: Some(prepared), row_storage, target, options,
                        }, LoadFence::ReservationLost(status)));
                        return false;
                    }
                }
                print_str(b"[driver-launch] boot/live load failed service=");
                print_str(spec.service_name.as_bytes());
                print_str(b" status=0x");
                print_hex(status.raw() as u32);
                print_str(b"\n");
                self.index += 1;
                return true;
            }
        };
        if let Some(prepared) = prepared {
            let Some(mut row_storage) = row_storage else {
                self.load = Some(LoadState::Fenced(EnteredLoad {
                    spec, prepared: Some(prepared), row_storage: None, target, options,
                }, LoadFence::MissingPreparedRow(Some(dc))));
                return false;
            };
            let PreparedBootDriverStart {
                owned, reservation, predecessors, dependent_devnodes,
            } = prepared;
            let mut batch = OwnedHostedPnpStartBatch::new(&dc, owned, options);
            batch.require_bootstrap_bus_pdos(dependent_devnodes);
            *row_storage = Some(PendingDriverStart {
                batch, reservation, bootstrap_predecessors: predecessors,
                owner: PendingDriverStartOwner::Boot { target, report_published: false },
                observed_wait_stage: None,
            });
            if pending.publish_from(reservation, &mut row_storage).is_err() {
                print_str(b"[driver-launch] boot START publication refused; owner fenced\n");
                self.load = Some(LoadState::UnpublishedStart(row_storage, dc));
                return false;
            }
        }
        if self.phase == Phase::ProviderSearch {
            let named_pipe_device = (&mut *self.object_client)
                .query_object("\\Device\\NamedPipe", true)
                .ok()
                .is_some_and(|info| {
                    info.route_kind == 2
                        && info.owner_component == driver_launch::IO_MANAGER_COMPONENT_ID
                        && driver_launch::device_owned_by_driver(info.owner_local_id, dc.driver_id)
                });
            if named_pipe_device {
                self.provider_found = true;
                self.provider = Some((dc, spec.driver_object_path));
                self.index += 1;
                self.phase = Phase::ProviderProof;
                return true;
            }
            print_str(b"[driver-launch] service ");
            print_str(spec.service_name.as_bytes());
            print_str(b" did not own \\Device\\NamedPipe\n");
        }
        self.index += 1;
        true
    }

    /// Drive in plan order. `admit_proof` is false until mounted-volume probes have run; it
    /// then permits the NPFS proof once provider search has truly settled. One retained load
    /// stops this pass and leaves every later service unentered.
    pub(super) unsafe fn drive(
        &mut self,
        pending: &mut nt_driver_start::PendingOperationTable<PendingDriverStart>,
        admit_proof: bool,
        admit_live_pnp: bool,
    ) -> u64 {
        let Some(_guard) = DriveGuard::enter() else { return 0 };
        if self.orphaned_load.is_some() { return 0; }
        let mut advanced = 0u64;
        loop {
            if let Some(load) = self.load.take() {
                match load {
                    LoadState::Entering(entered) => {
                        self.load = Some(LoadState::Entering(entered));
                        return advanced;
                    }
                    LoadState::Fenced(entered, fault) => {
                        self.load = Some(LoadState::Fenced(entered, fault));
                        return advanced;
                    }
                    LoadState::UnpublishedStart(row, dc) => {
                        self.load = Some(LoadState::UnpublishedStart(row, dc));
                        return advanced;
                    }
                    LoadState::Pending(entered, operation) => match operation.poll() {
                        driver_launch::DriverOperationProgress::Pending(operation) => {
                            self.load = Some(LoadState::Pending(entered, operation));
                            return advanced;
                        }
                        driver_launch::DriverOperationProgress::LoadDone(result) => {
                            if !self.settle_load(entered, result, pending) {
                                return advanced;
                            }
                            advanced += 1;
                            continue;
                        }
                        driver_launch::DriverOperationProgress::UnloadDone(result) => {
                            print_str(b"[driver-launch] typed boot load completion mismatch; owner fenced\n");
                            self.load = Some(LoadState::Fenced(entered,
                                LoadFence::TypedMismatch(result)));
                            return advanced;
                        }
                    },
                }
            }
            if self.phase == Phase::Done { return advanced; }
            if !admit_live_pnp && matches!(self.phase, Phase::LiveSystemPnp | Phase::LiveDemandPnp) {
                return advanced;
            }
            if self.phase == Phase::ProviderProof {
                if !admit_proof { return advanced; }
                if let Some((dc, path)) = self.provider.take() {
                    run_npfs_proofs(&mut *self.object_client, &dc, path.as_str(), &mut self.proof_passed);
                } else {
                    print_str(b"[driver-launch] no boot/system service published \\Device\\NamedPipe\n");
                }
                self.next_phase();
                advanced += 1;
                continue;
            }
            let plan = self.plan();
            let Some(spec) = plan.as_slice().get(self.index).copied() else {
                self.next_phase();
                advanced += 1;
                continue;
            };
            if matches!(self.phase, Phase::ProviderSearch | Phase::SystemRemainder)
                && driver_launch::driver_id_by_name(spec.driver_object_path.as_str()).is_some() {
                self.index += 1;
                advanced += 1;
                continue;
            }
            // The image is in a driver whose lane is not free: the cursor stays until it is.
            if unsafe {
                driver_launch::hosted_joined_service::host_busy(
                    spec.image_path.as_bytes(), spec.service_name.as_str())
            } {
                return advanced;
            }
            let options = match self.phase {
                Phase::ProviderSearch | Phase::SystemRemainder => HostedPnpStartOptions::boot_service(),
                Phase::LiveSystemPnp | Phase::LiveDemandPnp => HostedPnpStartOptions::config_pnp(),
                _ => unreachable!(),
            };
            let target = BootDriverStartReportTarget {
                trace: options.trace,
                pci: inline_launch_spec_has_pci_devnode(plan.devnodes_for(&spec)),
            };
            let prepared = match prepare_boot_driver_start(&spec, plan, pending) {
                Ok(prepared) => prepared,
                Err(()) => { self.index += 1; advanced += 1; continue; }
            };
            let row_storage = if let Some(prepared_start) = prepared.as_ref() {
                match reserve_pending_start_row() {
                    Some(storage) => Some(storage),
                    None => {
                        if pending.cancel(prepared_start.reservation).is_err() {
                            self.load = Some(LoadState::Fenced(EnteredLoad {
                                spec, prepared, row_storage: None, target, options,
                            }, LoadFence::MissingPreparedRow(None)));
                            return advanced;
                        }
                        print_str(b"[driver-launch] boot START row storage unavailable\n");
                        self.index += 1;
                        advanced += 1;
                        continue;
                    }
                }
            } else { None };
            // The state and START slot are published before the irreversible DriverEntry.
            self.load = Some(LoadState::Entering(EnteredLoad {
                spec, prepared, row_storage, target, options,
            }));
            let load = match exec_fs() {
                Some(fs) => driver_launch::begin_load_driver(
                    &fs, spec.image_path.as_bytes(), spec.class, spec.service_name.as_str(),
                    spec.driver_object_path.as_str(),
                    initial_system_driver_caller(),
                ),
                None => driver_launch::DriverLoad::Done(Err(nt_status::NtStatus::OBJECT_NAME_NOT_FOUND)),
            };
            let entered = match self.load.take() {
                Some(LoadState::Entering(entered)) => entered,
                other => {
                    print_str(b"[driver-launch] entered boot load owner displaced; load fenced\n");
                    self.load = other;
                    self.orphaned_load = Some(load);
                    return advanced;
                }
            };
            match driver_launch::PendingDriverOperation::try_load(load) {
                Ok(operation) => {
                    self.load = Some(LoadState::Pending(entered, operation));
                    return advanced;
                }
                Err(result) => {
                    if !self.settle_load(entered, result, pending) {
                        return advanced;
                    }
                    advanced += 1;
                }
            }
        }
    }
}
