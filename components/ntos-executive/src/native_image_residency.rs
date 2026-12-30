//! Canonical area/RVA backing and separately owned per-view mapping caps.

use super::*;
use core::fmt::Write;
use exec_handler::native_image_view::NativeImageViewDescriptor;
use nt_address_space::{FaultAccess, ImageFaultObservation};
use nt_memory_manager::borrowed_page_installation::{
    BorrowedPageInstallOutcome, BorrowedPageInstallation, BorrowedPageInstallationIo,
};
use nt_memory_manager::image_section::ImageAreaId;
use nt_memory_manager::image_source_page::{
    ImageSourcePage, ImageSourcePageIo, ImageSourcePageOutcome,
};
use nt_memory_manager::private_page_installation::{InstallationCap, InstallationEffect};
use nt_memory_manager::resident_mapping_revalidation::{
    ResidentMappingRevalidation, ResidentMappingRevalidationIo, ResidentMappingRevalidationOutcome,
};

const RESOURCES: u32 = nt_address_space::STATUS_INSUFFICIENT_RESOURCES;
const INVALID: u32 = nt_address_space::STATUS_INVALID_PARAMETER;

#[derive(Clone, Copy, Eq, PartialEq)]
struct SourceKey {
    area: ImageAreaId,
    rva: u32,
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct ViewPage {
    view: NativeImageViewDescriptor,
    page: u64,
    protection: u32,
}

struct SourceRow {
    owner: ImageSourcePage<SourceKey>,
    retiring: bool,
    revoke_acked: bool,
}
impl nt_memory_manager::PageRow for SourceRow {
    fn page_key(&self) -> (u64, u64) {
        let key = self.owner.descriptor();
        key.area.page_key(key.rva)
    }
}
static mut SOURCES: nt_memory_manager::PageRows<SourceRow> = nt_memory_manager::PageRows::new();
static mut INSTALL: Option<BorrowedPageInstallation<ViewPage>> = None;
static mut COW_SOURCE: Option<(ViewPage, u64)> = None;
#[derive(Clone, Copy, Eq, PartialEq)]
struct ResidentPage {
    target: ViewPage,
    record: nt_memory_manager::ClientFrameRecord,
}
static mut REVALIDATION: Option<ResidentMappingRevalidation<ResidentPage>> = None;
static BORROWED: AtomicBool = AtomicBool::new(false);
static SOURCE_FILL_TRACE: AtomicU64 = AtomicU64::new(0);
struct Borrow;
impl Borrow {
    fn acquire() -> Result<Self, u32> {
        BORROWED
            .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
            .map(|_| Self)
            .map_err(|_| RESOURCES)
    }
}
impl Drop for Borrow {
    fn drop(&mut self) {
        BORROWED.store(false, Ordering::Release);
    }
}

fn effect(label: u64) -> InstallationEffect {
    if label == 0 {
        InstallationEffect::Acknowledged
    } else {
        InstallationEffect::Refused(RESOURCES)
    }
}
fn current(handler: &ExecNtHandler, view: NativeImageViewDescriptor, page: u64) -> bool {
    handler
        .native_image_view_for_page(view.pi, page)
        .ok()
        .flatten()
        == Some(view)
}

struct SourceIo<'a> {
    handler: &'a ExecNtHandler,
    view: NativeImageViewDescriptor,
    revoke_acked: &'a mut bool,
    acknowledged_page: Option<&'a [u8; 4096]>,
}
fn trace_source_fill(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    key: SourceKey,
    offset: Option<u64>,
    outcome: &str,
    status: u32,
) {
    let sequence = SOURCE_FILL_TRACE.fetch_add(1, Ordering::Relaxed);
    if sequence >= 16 && !sequence.is_power_of_two() {
        return;
    }
    let mut record = nt_printf::record::RecordBuffer::<384>::new();
    let _ = writeln!(
        record,
        "[native-image-source] {} area={:?} rva=0x{:x} view_pi={} base=0x{:x} section_offset=0x{:x} read_offset={:?} caller_pi={} tid={} badge={} ssn=0x{:x} status=0x{:x}",
        outcome, key.area, key.rva, view.pi, view.base, view.section_offset, offset,
        handler.pi, handler.current_tid, handler.current_badge,
        handler.current_service_number, status,
    );
    sel4_rt::print_record(if record.overflowed() {
        b"[native-image-source] trace truncated\n"
    } else {
        record.bytes()
    });
}
impl ImageSourcePageIo<SourceKey> for SourceIo<'_> {
    fn acquire(&mut self, _: SourceKey) -> Result<InstallationCap, u32> {
        unsafe {
            frame_acquisition::acquire(self.view.scratch_base).map(|cap| InstallationCap { cap })
        }
    }
    fn initialize(&mut self, key: SourceKey, frame: InstallationCap) -> InstallationEffect {
        let Some(source) = self.handler.image_sections.source_for_view(self.view.view) else {
            return InstallationEffect::Refused(INVALID);
        };
        if key.area != self.view.view.area() || !source.has_readable_image() {
            return InstallationEffect::Refused(INVALID);
        }
        let plan = if self.acknowledged_page.is_none() {
            match source.layout.image_page_fill_plan(key.rva, source.backing.file_extent) {
                Ok(plan) => Some(plan),
                Err(_) => return InstallationEffect::Refused(INVALID),
            }
        } else { None };
        let mut wrote = false;
        let mut read_offset = None;
        let result = unsafe {
            temporary_frame_alias::with_scratch_range(
                frame.cap,
                self.view.scratch_base,
                0..4096,
                true,
                |address| {
                    // read_into_page zeroes before its first read, so the frame is dirty from
                    // here on: an alias failure after entry is uncertain, a refused READ is not.
                    wrote = true;
                    let page = core::slice::from_raw_parts_mut(address as *mut u8, 4096);
                    if let Some(acknowledged_page) = self.acknowledged_page {
                        page.copy_from_slice(acknowledged_page);
                        Ok(())
                    } else {
                        plan.as_ref().unwrap().read_into_page(page, |offset, output| {
                            read_offset = Some(offset);
                            source.read_exact(self.handler, key.area, offset, output)?;
                            Ok::<usize, u32>(output.len())
                        })
                        .map_err(|error| match error {
                            nt_pe_loader::ImagePageReadError::Read(status) => status,
                            nt_pe_loader::ImagePageReadError::ShortRead { .. } => 0xc000_0185,
                            nt_pe_loader::ImagePageReadError::InvalidPageSize(_) => INVALID,
                        })
                    }
                },
            )
        };
        let effect = nt_memory_manager::image_source_page::source_fill_effect(
            result, wrote, temporary_frame_alias::backing_release_available());
        match effect {
            InstallationEffect::Acknowledged => {}
            InstallationEffect::Refused(status) =>
                trace_source_fill(self.handler, self.view, key, read_offset, "refused", status),
            InstallationEffect::Uncertain(status) =>
                trace_source_fill(self.handler, self.view, key, read_offset, "uncertain", status),
        }
        effect
    }
    fn release(&mut self, key: SourceKey, frame: InstallationCap) -> InstallationEffect {
        release_source(key, frame, self.revoke_acked)
    }
}

fn release_source(
    _: SourceKey,
    frame: InstallationCap,
    revoke_acked: &mut bool,
) -> InstallationEffect {
    unsafe {
        if let Err(status) = frame_recycle::prepare(frame.cap) {
            return InstallationEffect::Refused(status);
        }
        // Cache originals are never mapped. All copied caps must have drained before purge.
        if !*revoke_acked {
            let label = cnode_revoke_r(frame.cap);
            if label != 0 {
                return effect(label);
            }
            *revoke_acked = true;
        }
        match frame_recycle::publish(frame.cap) {
            Ok(()) => InstallationEffect::Acknowledged,
            Err(status) => InstallationEffect::Refused(status),
        }
    }
}

unsafe fn source_row(area: ImageAreaId, rva: u32) -> Option<&'static SourceRow> {
    let rows = &*core::ptr::addr_of!(SOURCES);
    let (area, page) = area.page_key(rva);
    rows.find(area, page).map(|at| &rows[at])
}

pub(crate) unsafe fn has_source_row(area: ImageAreaId, rva: u32) -> bool {
    source_row(area, rva).is_some()
}

pub(crate) unsafe fn source_page_ready(area: ImageAreaId, rva: u32) -> bool {
    ready_source_frame(area, rva).is_ok()
}

pub(crate) unsafe fn source_page_state(
    area: ImageAreaId, rva: u32,
) -> Option<nt_memory_manager::image_source_page::ImageSourcePageState> {
    source_row(area, rva).map(|row| row.owner.state())
}

pub(crate) unsafe fn has_private_page(view: NativeImageViewDescriptor, page: u64) -> bool {
    (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY)).get(view.pi as u64, page)
        .is_some_and(|record| record.is_resident() && record.owns_frame
            && record.lifetime == nt_memory_manager::MemoryLifetime::Process(view.process))
}

pub(crate) unsafe fn ensure_source_page_from_acknowledged_bytes(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    rva: u32,
    bytes: &[u8; 4096],
) -> Result<u64, u32> {
    ensure_source_page_inner(handler, view, rva, Some(bytes))
}

unsafe fn ensure_source_page(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    rva: u32,
) -> Result<u64, u32> {
    ensure_source_page_inner(handler, view, rva, None)
}

unsafe fn ensure_source_page_inner(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    rva: u32,
    acknowledged_page: Option<&[u8; 4096]>,
) -> Result<u64, u32> {
    let key = SourceKey {
        area: view.view.area(),
        rva,
    };
    let rows = &mut *core::ptr::addr_of_mut!(SOURCES);
    let (area, page) = key.area.page_key(rva);
    let index = match rows.find(area, page) {
        Some(index) => index,
        None => {
            let _durable = allocator::enter_durable();
            rows.insert(SourceRow {
                owner: ImageSourcePage::new(key),
                retiring: false,
                revoke_acked: false,
            }).map_err(|_| RESOURCES)?;
            rows.len() - 1
        }
    };
    let row = rows.row_mut(index).ok_or(INVALID)?;
    if row.retiring {
        return Err(RESOURCES);
    }
    match row.owner.advance(&mut SourceIo {
        handler,
        view,
        revoke_acked: &mut row.revoke_acked,
        acknowledged_page,
    }) {
        ImageSourcePageOutcome::Ready(frame) => Ok(frame.cap),
        ImageSourcePageOutcome::Failed(status) => {
            rows.swap_remove(index);
            Err(status)
        }
        ImageSourcePageOutcome::Retained(status) | ImageSourcePageOutcome::Quarantined(status) => {
            Err(status)
        }
        ImageSourcePageOutcome::Retired => Err(INVALID),
    }
}

struct ViewIo<'a> {
    handler: &'a ExecNtHandler,
    stage: &'a mut &'static str,
}
impl BorrowedPageInstallationIo<ViewPage> for ViewIo<'_> {
    fn reserve(&mut self) -> Result<InstallationCap, u32> {
        *self.stage = "shared-cap-reserve";
        try_alloc_slot()
            .map(|cap| InstallationCap { cap })
            .ok_or(RESOURCES)
    }
    fn copy(
        &mut self,
        source: InstallationCap,
        destination: InstallationCap,
    ) -> InstallationEffect {
        *self.stage = "shared-cap-copy";
        unsafe { effect(copy_cap_into_r(source.cap, destination.cap)) }
    }
    fn map(&mut self, target: ViewPage, destination: InstallationCap) -> InstallationEffect {
        *self.stage = "shared-cap-map";
        if !current(self.handler, target.view, target.page) {
            return InstallationEffect::Refused(INVALID);
        }
        unsafe {
            effect(page_map_r(
                destination.cap,
                target.page,
                vm_page_rights(target.protection),
                target.view.pml4,
            ))
        }
    }
    fn publish(&mut self, target: ViewPage, destination: InstallationCap) -> InstallationEffect {
        *self.stage = "shared-cap-publish";
        if !current(self.handler, target.view, target.page) {
            return InstallationEffect::Refused(INVALID);
        }
        if unsafe {
            csrss_frame_put_section_mapping(
                target.view.pi as u64,
                nt_memory_manager::MemoryLifetime::Process(target.view.process),
                target.page,
                destination.cap,
                0,
            )
        } {
            InstallationEffect::Acknowledged
        } else {
            InstallationEffect::Refused(RESOURCES)
        }
    }
    fn unmap(&mut self, cap: InstallationCap) -> InstallationEffect {
        *self.stage = "shared-cap-unmap";
        unsafe { effect(page_unmap_r(cap.cap)) }
    }
    fn delete(&mut self, cap: InstallationCap) -> InstallationEffect {
        *self.stage = "shared-cap-delete";
        unsafe { effect(cnode_delete_r(cap.cap)) }
    }
    fn recycle(&mut self, cap: InstallationCap) -> InstallationEffect {
        *self.stage = "shared-cap-recycle";
        match unsafe { root_slot_recycle::publish_unretyped(cap.cap) } {
            Ok(()) => InstallationEffect::Acknowledged,
            Err(_) => InstallationEffect::Refused(INVALID),
        }
    }
}

unsafe fn install_view_page(
    handler: &mut ExecNtHandler,
    target: ViewPage,
    source: u64,
    stage: &mut &'static str,
) -> Result<(), u32> {
    let pending = &mut *core::ptr::addr_of_mut!(INSTALL);
    if let Some(owner) = pending.as_mut() {
        *stage = "shared-prior-install";
        match owner.advance(&mut ViewIo { handler, stage }) {
            BorrowedPageInstallOutcome::Published | BorrowedPageInstallOutcome::Failed(_) => {
                *pending = None
            }
            BorrowedPageInstallOutcome::Retained(status)
            | BorrowedPageInstallOutcome::Quarantined(status) => return Err(status),
        }
    }
    let registry = &*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY);
    *stage = "shared-registry-admission";
    if !registry.memory_available(target.view.pi as u64, target.page, 4096) {
        return Err(RESOURCES);
    }
    if let Some(record) = registry.get(target.view.pi as u64, target.page) {
        return if record.is_resident()
            && record.lifetime == nt_memory_manager::MemoryLifetime::Process(target.view.process)
        {
            Ok(())
        } else {
            Err(INVALID)
        };
    }
    *stage = "shared-working-set-admission";
    handler.ensure_process_working_set_admission(
        target.view.pi,
        target.page,
        target.view.scratch_base,
    )?;
    *stage = "shared-memory-access";
    hosted_thread_memory_access(target.view.pi as u64, target.page, 4096)?;
    *stage = "shared-page-table";
    ensure_process_user_page_table(handler, target.view.pi, target.page, target.view.pml4)?;
    *pending = BorrowedPageInstallation::new(target, InstallationCap { cap: source });
    *stage = "shared-install-owner";
    let outcome = pending
        .as_mut()
        .ok_or(INVALID)?
        .advance(&mut ViewIo { handler, stage });
    match outcome {
        BorrowedPageInstallOutcome::Published => {
            *pending = None;
            Ok(())
        }
        BorrowedPageInstallOutcome::Failed(status) => {
            *pending = None;
            Err(status)
        }
        BorrowedPageInstallOutcome::Retained(status)
        | BorrowedPageInstallOutcome::Quarantined(status) => Err(status),
    }
}

pub(crate) unsafe fn service_native_image_page_residency(
    handler: &mut ExecNtHandler,
    view: NativeImageViewDescriptor,
    page: u64,
    access: FaultAccess,
    observation: ImageFaultObservation,
) -> Result<(), u32> {
    let mut stage = "borrow";
    let admission = service_page_residency(handler, view, page, access, observation,
        ImageCopyMode::Direct, &mut stage);
    if admission.is_ok() && observation == ImageFaultObservation::NotPresent {
        crate::user_fault_census::neighbours_mapped(map_ready_neighbours(handler, view, page));
    }
    let result = admission.map(|_| ());
    if let Err(status) = result {
        if observation != ImageFaultObservation::CopyAccess {
            trace_image_fault_failure(handler, view, page, access, observation, stage, status);
        }
    }
    result
}

/// Map the pages around an answered fault that need no read, so that they do not fault too.
/// Nobody asked for them: the first one that cannot be mapped ends it.
unsafe fn map_ready_neighbours(
    handler: &mut ExecNtHandler,
    view: NativeImageViewDescriptor,
    fault: u64,
) -> u64 {
    use nt_address_space::image_fault_cluster::{
        image_fault_cluster, untouched_image_page_protection,
    };
    let Ok(_borrow) = Borrow::acquire() else { return 0; };
    // With a hard limit every page takes the place of one that was used.
    if (&*core::ptr::addr_of!(PROCESS_WORKING_SETS)).limits(view.pi as u64)
        .is_some_and(|limits| limits.hard_limit)
    {
        return 0;
    }
    let mut mapped = 0;
    for page in image_fault_cluster(fault, view.base, view.size)
        .step_by(nt_address_space::PAGE_SIZE as usize)
    {
        let resident = (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY))
            .get(view.pi as u64, page).is_some();
        // A page in a paging file is this process's own copy.
        if resident || (&*core::ptr::addr_of!(PROCESS_PAGEFILE))
            .lifetime(view.pi as u64, page).is_some()
        {
            continue;
        }
        let source = view.section_offset.checked_add(page - view.base)
            .and_then(|rva| u32::try_from(rva).ok())
            .and_then(|rva| ready_source_frame(view.view.area(), rva).ok());
        let protection = process_committed_mapping_basic_information(view.pi as u64, page)
            .and_then(|info| untouched_image_page_protection(view.base, &info));
        let (Some(source), Some(protection)) = (source, protection) else { continue; };
        let target = ViewPage { view, page, protection };
        if install_view_page(handler, target, source, &mut "neighbour").is_err() {
            break;
        }
        mapped += 1;
    }
    mapped
}

/// Copy admission may map a ready image page, but must hand an unready routed source to an
/// owned page-in worker before any File READ. The decision and source state are checked under
/// the same borrow as the page installation.
pub(crate) unsafe fn admit_native_image_copy_page(
    handler: &mut ExecNtHandler,
    view: NativeImageViewDescriptor,
    page: u64,
    access: FaultAccess,
) -> Result<bool, u32> {
    let mut stage = "borrow";
    service_page_residency(
        handler, view, page, access, ImageFaultObservation::CopyAccess, ImageCopyMode::DeferRouted, &mut stage,
    )
    .map(|outcome| outcome == ImageCopyAdmission::NeedsRoutedPageIn)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ImageCopyAdmission {
    Resident,
    NeedsRoutedPageIn,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum ImageCopyMode {
    Direct,
    DeferRouted,
}

unsafe fn ready_source_frame(area: ImageAreaId, rva: u32) -> Result<u64, u32> {
    source_row(area, rva)
        .filter(|row| !row.retiring && !row.revoke_acked)
        .and_then(|row| row.owner.ready_frame())
        .map(|frame| frame.cap)
        .ok_or(INVALID)
}

struct ResidentIo<'a> {
    handler: &'a ExecNtHandler,
    rva: u32,
}
impl ResidentMappingRevalidationIo<ResidentPage> for ResidentIo<'_> {
    fn validate_current(
        &mut self,
        resident: &ResidentPage,
        mapped: InstallationCap,
        backing: InstallationCap,
    ) -> Result<(), u32> {
        let target = resident.target;
        let record = resident.record;
        if !current(self.handler, target.view, target.page)
            || !record.is_resident()
            || record.lifetime != nt_memory_manager::MemoryLifetime::Process(target.view.process)
            || mapped.cap != record.frame
            || unsafe {
                (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY))
                    .get(target.view.pi as u64, target.page)
            } != Some(record)
        {
            return Err(INVALID);
        }
        let info = unsafe {
            process_committed_mapping_basic_information(target.view.pi as u64, target.page)
        }
        .ok_or(INVALID)?;
        let map_protection = if record.owns_frame {
            nt_address_space::private_backing_protection(info.protect)
        } else {
            nt_address_space::image_view_fault_plan(info.protect, false).map_protection
        };
        if info.allocation_base != target.view.base
            || info.type_ != nt_address_space::MEM_IMAGE
            || info.state != nt_address_space::MEM_COMMIT
            || map_protection != target.protection
        {
            return Err(INVALID);
        }
        let exact_backing = if record.owns_frame {
            unsafe {
                frame_recycle::validate_owned_backing(record.owned_backing_cap)?;
            }
            record.owned_backing_cap
        } else {
            unsafe { ready_source_frame(target.view.view.area(), self.rva)? }
        };
        if exact_backing == 0 || backing.cap != exact_backing {
            return Err(INVALID);
        }
        Ok(())
    }
    fn frame_address(&mut self, cap: InstallationCap) -> Result<u64, u32> {
        unsafe { get_frame_paddr_checked(cap.cap) }
    }
    fn map_existing(
        &mut self,
        resident: &ResidentPage,
        mapped: InstallationCap,
    ) -> InstallationEffect {
        let target = resident.target;
        unsafe {
            effect(page_map_r(
                mapped.cap,
                target.page,
                vm_page_rights(target.protection),
                target.view.pml4,
            ))
        }
    }
}

unsafe fn revalidate_resident_image_page(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    page: u64,
    protection: u32,
    rva: u32,
    record: nt_memory_manager::ClientFrameRecord,
) -> Result<(), u32> {
    let target = ResidentPage {
        target: ViewPage {
            view,
            page,
            protection: if record.owns_frame {
                nt_address_space::private_backing_protection(protection)
            } else {
                nt_address_space::image_view_fault_plan(protection, false).map_protection
            },
        },
        record,
    };
    let backing = if record.owns_frame {
        record.owned_backing_cap
    } else {
        ready_source_frame(view.view.area(), rva)?
    };
    let pending = &mut *core::ptr::addr_of_mut!(REVALIDATION);
    if let Some(owner) = pending {
        if owner.descriptor() != target
            || owner.mapped().cap != record.frame
            || owner.source().cap != backing
        {
            return Err(RESOURCES);
        }
    } else {
        *pending = Some(ResidentMappingRevalidation::begin(
            target,
            InstallationCap { cap: record.frame },
            InstallationCap { cap: backing },
            true,
        )?);
    }
    match pending
        .as_mut()
        .ok_or(INVALID)?
        .advance(&mut ResidentIo { handler, rva })
    {
        ResidentMappingRevalidationOutcome::Revalidated => {
            *pending = None;
            Ok(())
        }
        ResidentMappingRevalidationOutcome::Refused(status) => {
            *pending = None;
            Err(status)
        }
        ResidentMappingRevalidationOutcome::Quarantined(status) => Err(status),
    }
}

/// Pending native effects deny cleanup/access; this observation never grants backing authority.
pub(crate) fn memory_available(pi: u64, base: u64, size: u64) -> bool {
    unsafe {
        (&*core::ptr::addr_of!(REVALIDATION))
            .as_ref()
            .is_none_or(|owner| {
                let target = owner.descriptor().target;
                !owner.blocks_retirement()
                    || target.view.pi as u64 != pi
                    || size == 0
                    || base
                        .checked_add(size)
                        .is_some_and(|end| end <= target.page || base >= target.page + 4096)
            })
    }
}

unsafe fn trace_image_fault_failure(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
    page: u64,
    access: FaultAccess,
    observation: ImageFaultObservation,
    stage: &str,
    status: u32,
) {
    // Copy evidence after the residency borrow ends; the record grants no new access authority.
    let current_process = handler.capture_process_identity(view.pi);
    let source = handler
        .image_sections
        .source_for_view(view.view)
        .map(|source| (source.backing, source.layout.headers().image_base));
    let mapping = process_committed_mapping_basic_information(view.pi as u64, page);
    let resident = (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY)).get(view.pi as u64, page);
    let rva = page
        .checked_sub(view.base)
        .and_then(|offset| view.section_offset.checked_add(offset));
    let mut record = nt_printf::record::RecordBuffer::<3072>::new();
    let _ = writeln!(
        record,
        "[native-image-fault-failure] stage={stage} status=0x{status:08x} access={access:?} observation={observation:?} page=0x{page:x} rva={rva:x?} view={view:x?} current-process={current_process:?} source-and-preferred={source:x?} mapping={mapping:x?} resident={resident:x?}"
    );
    sel4_rt::print_record(if record.overflowed() {
        b"[native-image-fault-failure] record-truncated\n"
    } else {
        record.bytes()
    });
}

unsafe fn service_page_residency(
    handler: &mut ExecNtHandler,
    view: NativeImageViewDescriptor,
    page: u64,
    access: FaultAccess,
    observation: ImageFaultObservation,
    mode: ImageCopyMode,
    stage: &mut &'static str,
) -> Result<ImageCopyAdmission, u32> {
    let _borrow = Borrow::acquire()?;
    *stage = "view-identity";
    if !current(handler, view, page) || page & 0xfff != 0 {
        return Err(INVALID);
    }
    *stage = "memory-access";
    hosted_thread_memory_access(view.pi as u64, page, 4096)?;
    *stage = "rva";
    let rva = view
        .section_offset
        .checked_add(page.checked_sub(view.base).ok_or(INVALID)?)
        .and_then(|rva| u32::try_from(rva).ok())
        .ok_or(INVALID)?;
    *stage = "source";
    let source = handler
        .image_sections
        .source_for_view(view.view)
        .ok_or(INVALID)?;
    *stage = "fill-plan";
    source
        .layout
        .image_page_fill_plan(rva, source.backing.file_extent)
        .map_err(|_| INVALID)?;
    let routed_source = matches!(
        source.contents,
        crate::native_image_sections::NativeImageContents::RetainedRouted
    );
    let routed_source_readable = !routed_source || source.has_readable_image();
    *stage = "committed-mapping";
    let info = process_committed_mapping_basic_information(view.pi as u64, page)
        .ok_or(nt_address_space::STATUS_NOT_COMMITTED)?;
    *stage = "mapping-identity";
    if info.allocation_base != view.base
        || info.type_ != nt_address_space::MEM_IMAGE
        || info.state != nt_address_space::MEM_COMMIT
    {
        return Err(INVALID);
    }
    let protection = info.protect;
    *stage = "access";
    nt_address_space::image_view_fault_access_status(protection, access)?;
    let fault_plan =
        nt_address_space::image_view_fault_plan(protection, access == FaultAccess::Write);
    if let Some(record) = (&*core::ptr::addr_of!(CLIENT_FRAME_REGISTRY)).get(view.pi as u64, page) {
        *stage = "resident-identity";
        if !record.is_resident()
            || record.lifetime != nt_memory_manager::MemoryLifetime::Process(view.process)
        {
            return Err(INVALID);
        }
        if observation == ImageFaultObservation::NotPresent
            && (record.owns_frame || !fault_plan.copy_on_write)
        {
            *stage = "resident-revalidation";
            return revalidate_resident_image_page(handler, view, page, protection, rva, record)
                .map(|()| ImageCopyAdmission::Resident);
        }
        if record.owns_frame {
            // A private COW page already contains loader/application changes; never refill it.
            if observation == ImageFaultObservation::Protection {
                if !fault_plan.copy_on_write {
                    *stage = "resident-private-fault";
                    return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
                }
                *stage = "private-reprotect";
                return vm_reprotect_private_page(
                    view.pi,
                    view.process,
                    page,
                    nt_address_space::image_view_fault_plan(protection, false).map_protection,
                    fault_plan.map_protection,
                    view.pml4,
                ).map(|()| ImageCopyAdmission::Resident);
            }
            return Ok(ImageCopyAdmission::Resident);
        }
        if observation == ImageFaultObservation::Protection && !fault_plan.copy_on_write {
            *stage = "resident-shared-fault";
            return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
        }
    } else if observation == ImageFaultObservation::Protection {
        return Err(nt_address_space::STATUS_ACCESS_VIOLATION);
    }
    *stage = "pagefile-restore";
    if handler.restore_process_pagefile_page(view.pi, page, view.pml4, view.scratch_base)? {
        return Ok(ImageCopyAdmission::Resident);
    }
    *stage = "source-page";
    if mode == ImageCopyMode::DeferRouted && routed_source
        && !source_page_ready(view.view.area(), rva)
    {
        if !routed_source_readable {
            return Err(INVALID);
        }
        return Ok(ImageCopyAdmission::NeedsRoutedPageIn);
    }
    let source_frame = match ensure_source_page(handler, view, rva) {
        Ok(frame) => frame,
        Err(status) => {
            if routed_source && observation == ImageFaultObservation::CopyAccess {
                // The provider could not supply these bytes inline. Name the page so the
                // syscall tail can wait for it on the owned page-in worker.
                handler.routed_input_pagein = Some(nt_syscall::input_pagein::DeferredInputPage {
                    caller_thread: handler.current_tid,
                    process_index: view.pi,
                    page,
                    write: access == FaultAccess::Write,
                    source: nt_syscall::input_pagein::InputPageSource::Image,
                });
            }
            return Err(status);
        }
    };
    if fault_plan.copy_on_write {
        let target = ViewPage {
            view,
            page,
            protection: fault_plan.map_protection,
        };
        let preparation = &mut *core::ptr::addr_of_mut!(COW_SOURCE);
        *stage = "cow-owner";
        if preparation.is_some_and(|(old, frame)| old != target || frame != source_frame) {
            return Err(RESOURCES);
        }
        // Retain the exact source fence before withdrawing the borrowed mapping. This persists
        // through cleanup/initializer refusal, independently of the old resident row.
        *preparation = Some((target, source_frame));
        let access = retirement_memory_access::Access::Ordinary;
        *stage = "cow-withdraw";
        client_frame_cleanup::release_with_access(view.pi as u64, page, &access)?;
        *stage = "cow-install";
        let result = hosted_private_page_installation::map_private_page_from_frame(
            handler,
            view.pi,
            page,
            fault_plan.map_protection,
            view.pml4,
            view.scratch_base,
            source_frame,
        );
        if result.is_ok() || !hosted_private_page_installation::references_source_cap(source_frame)
        {
            *preparation = None;
        }
        return result.map(|()| ImageCopyAdmission::Resident);
    }
    *stage = "shared-install";
    install_view_page(
        handler,
        ViewPage {
            view,
            page,
            protection: fault_plan.map_protection,
        },
        source_frame,
        stage,
    ).map(|()| ImageCopyAdmission::Resident)
}

/// Invoked only by checked ImageSectionPurge after the authority's references have drained.
pub(crate) unsafe fn purge_area(area: ImageAreaId) -> Result<(), u32> {
    let _borrow = Borrow::acquire()?;
    if (&*core::ptr::addr_of!(REVALIDATION))
        .as_ref()
        .is_some_and(|owner| {
            owner.descriptor().target.view.view.area() == area && owner.blocks_retirement()
        })
    {
        return Err(RESOURCES);
    }
    if (&*core::ptr::addr_of!(INSTALL))
        .as_ref()
        .is_some_and(|owner| owner.descriptor().view.view.area() == area)
    {
        return Err(RESOURCES);
    }
    if (&*core::ptr::addr_of!(COW_SOURCE))
        .is_some_and(|(target, _)| target.view.view.area() == area)
    {
        return Err(RESOURCES);
    }
    let rows = &mut *core::ptr::addr_of_mut!(SOURCES);
    let mut index = 0;
    while index < rows.len() {
        let key = rows[index].owner.descriptor();
        if key.area != area {
            index += 1;
            continue;
        }
        let row = rows.row_mut(index).ok_or(INVALID)?;
        // A refused initializer may already own retirement cleanup without ever becoming Ready.
        row.retiring |= row.owner.is_retiring();
        if !row.retiring {
            if frame_acquisition::backing_release_available()
                && temporary_frame_alias::backing_release_available()
                && row.owner.abort_unentered(key)
            {
                rows.swap_remove(index);
                continue;
            }
            let frame = row.owner.ready_frame().ok_or(RESOURCES)?;
            if hosted_private_page_installation::references_source_cap(frame.cap) {
                return Err(RESOURCES);
            }
            if !row.owner.begin_retirement(key) {
                return Err(RESOURCES);
            }
            row.retiring = true;
        }
        match row.owner.advance(&mut PurgeIo {
            revoke_acked: &mut row.revoke_acked,
        }) {
            ImageSourcePageOutcome::Retired | ImageSourcePageOutcome::Failed(_) => {
                rows.swap_remove(index);
            }
            ImageSourcePageOutcome::Retained(status)
            | ImageSourcePageOutcome::Quarantined(status) => return Err(status),
            ImageSourcePageOutcome::Ready(_) => return Err(INVALID),
        }
    }
    Ok(())
}

struct PurgeIo<'a> {
    revoke_acked: &'a mut bool,
}
impl ImageSourcePageIo<SourceKey> for PurgeIo<'_> {
    fn acquire(&mut self, _: SourceKey) -> Result<InstallationCap, u32> {
        Err(INVALID)
    }
    fn initialize(&mut self, _: SourceKey, _: InstallationCap) -> InstallationEffect {
        InstallationEffect::Refused(INVALID)
    }
    fn release(&mut self, key: SourceKey, frame: InstallationCap) -> InstallationEffect {
        release_source(key, frame, self.revoke_acked)
    }
}

pub(crate) unsafe fn drain_view(
    handler: &ExecNtHandler,
    view: NativeImageViewDescriptor,
) -> Result<(), u32> {
    let _borrow = Borrow::acquire()?;
    if (&*core::ptr::addr_of!(REVALIDATION))
        .as_ref()
        .is_some_and(|owner| owner.descriptor().target.view == view && owner.blocks_retirement())
    {
        return Err(RESOURCES);
    }
    let pending = &mut *core::ptr::addr_of_mut!(INSTALL);
    if let Some(owner) = pending
        .as_mut()
        .filter(|owner| owner.descriptor().view == view)
    {
        if owner.abort_unentered(owner.descriptor()) {
            *pending = None;
        } else {
            let mut stage = "shared-retirement";
            match owner.advance(&mut ViewIo {
                handler,
                stage: &mut stage,
            }) {
                BorrowedPageInstallOutcome::Published | BorrowedPageInstallOutcome::Failed(_) => {
                    *pending = None
                }
                BorrowedPageInstallOutcome::Retained(status)
                | BorrowedPageInstallOutcome::Quarantined(status) => return Err(status),
            }
        }
    }
    hosted_private_page_installation::drain_for_process(handler, view.process)?;
    let preparation = &mut *core::ptr::addr_of_mut!(COW_SOURCE);
    if preparation.is_some_and(|(target, _)| target.view == view) {
        *preparation = None;
    }
    Ok(())
}
