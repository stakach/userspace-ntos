//! Exact kernel Section pointers and physical provider-VSpace views of canonical backing.

use crate::*;
use alloc::{boxed::Box, vec::Vec};
use crate::exec_handler::section_create::ReservedGenericDataSection;
use crate::spawn_hosts::shared_ingress::owner::runtime;
use crate::win32k_subsystem::RootProviderPoolAllocation;
use nt_memory_manager::{ProviderClientSectionAlias, ProviderSectionView, ProviderVspaceIdentity,
    SectionReference};
use nt_user_host::provider_alias_bank::{ProviderAliasHandle, ProviderAliasRequest};

const INVALID: u32 = nt_process::STATUS_INVALID_HANDLE;
const NO_MEMORY: u32 = nt_process::STATUS_INSUFFICIENT_RESOURCES;
const FAILED: u32 = 0xc000_0001;
const NOT_SUPPORTED: u32 = 0xc000_00bb;
const BUSY: u32 = 0x8000_0011;
const VIEW_START: u64 = nt_executive_layout::component::SECTION_VIEWS.base;
const VIEW_END: u64 = nt_executive_layout::component::SECTION_VIEWS.end();
const TABLE_SIZE: u64 = 0x20_0000;
const DESCRIPTOR_SIZE: u64 = 8;

/// A failed physical capability operation has an owned object but no proof that the
/// operation had no effect. The caller must retain its original Section Call and Reply.
pub(crate) enum PrepareFailure {
    Definite(u32),
    EffectUncertain { address: u64 },
}

impl From<u32> for PrepareFailure {
    fn from(status: u32) -> Self { Self::Definite(status) }
}
const _: () = assert!(VIEW_START & (TABLE_SIZE - 1) == 0);
const _: () = assert!(VIEW_START < VIEW_END);

#[derive(Clone, Copy, Default)]
struct Cap {
    slot: u64,
    created: bool,
    mapped: bool,
    uncertain: bool,
}

struct Mapping {
    view: ProviderSectionView,
    provenance: crate::provider_section_receipts::MappingProvenance,
    span: u64,
    frames: Vec<Cap>,
    tables: Vec<Cap>,
    published: bool,
    retiring: bool,
    uncertain: bool,
}

struct ClientPage {
    request: ProviderAliasRequest,
    handle: Option<ProviderAliasHandle>,
}

struct ClientMapping {
    eprocess: u64,
    pi: usize,
    process: nt_types::ProcessIdentity,
    pml4: u64,
    base: u64,
    size: u64,
    alias: Option<ProviderClientSectionAlias>,
    pages: Vec<ClientPage>,
    references: u64,
    retiring: bool,
    uncertain: bool,
}

struct Object {
    allocation: Option<RootProviderPoolAllocation>,
    address: u64,
    physical: runtime::PhysicalSource,
    vspace: Cap,
    references: Vec<SectionReference>,
    maps: Vec<Box<Mapping>>,
    clients: Vec<Box<ClientMapping>>,
    published: bool,
    retiring: bool,
    uncertain: bool,
}

impl Object {
    /// A retiring object that is still mapped or referenced waits for its last user, and that
    /// user's release retires it.
    fn can_retire(&self) -> bool {
        self.retiring && !self.uncertain && self.references.is_empty()
            && self.maps.is_empty() && self.clients.is_empty()
    }

    /// Whether [`redrive`] can do anything for this object.
    fn has_cleanup(&self) -> bool {
        self.can_retire() || self.maps.iter().any(|mapping| mapping.retiring && !mapping.uncertain)
    }
}

static mut OBJECTS: Vec<Box<Object>> = Vec::new();
/// Whether a section object or a view may have cleanup left for [`redrive`].
static CLEANUP: AtomicBool = AtomicBool::new(false);

fn note_cleanup() { CLEANUP.store(true, Ordering::Release); }

fn map_failure(stage: &[u8], address: u64, status: u32) -> u32 {
    print_str(b"[kernel-section-map-failed] stage="); print_str(stage);
    print_str(b" pointer=0x"); print_hex_u64(address);
    print_str(b" status=0x"); print_hex(status); print_str(b"\n");
    status
}

unsafe fn table(handler: *mut ExecNtHandler) -> Result<*mut GenericSectionTable, u32> {
    if handler.is_null() {
        crate::service_sec_image::bootstrap_section_table()
    } else {
        crate::service_sec_image::registered_section_table_for_handler(handler)
    }
}

pub(crate) unsafe fn table_for_map_validation(
    handler: *mut ExecNtHandler,
) -> Result<*mut GenericSectionTable, u32> { table(handler) }

unsafe fn object(address: u64, physical: runtime::PhysicalSource) -> Result<*mut Object, u32> {
    (&mut *core::ptr::addr_of_mut!(OBJECTS)).iter_mut()
        .find(|row| address != 0 && row.address == address
            && row.physical.domain == physical.domain && row.physical.pml4 == physical.pml4)
        .map(|row| &mut **row as *mut Object).ok_or(INVALID)
}

fn provider_identity(physical: runtime::PhysicalSource) -> Result<ProviderVspaceIdentity, u32> {
    match physical.domain {
        runtime::PhysicalDomain::Provider { domain, .. } if domain.is_valid() => {
            Ok(ProviderVspaceIdentity { domain: domain.domain, generation: domain.generation })
        }
        _ => Err(NOT_SUPPORTED),
    }
}

/// Ownership is durably recorded before copying the physical VSpace capability.
pub(crate) unsafe fn prepare(
    handler: &mut ExecNtHandler,
    mut reserved: ReservedGenericDataSection,
    physical: runtime::PhysicalSource,
) -> Result<u64, PrepareFailure> {
    let _durable = crate::allocator::enter_durable();
    if provider_identity(physical).is_err() || physical.pml4 == 0 {
        reserved.abort(handler);
        return Err(NOT_SUPPORTED.into());
    }
    if (&mut *core::ptr::addr_of_mut!(OBJECTS)).try_reserve(1).is_err() {
        reserved.abort(handler);
        return Err(NO_MEMORY.into());
    }
    let mut references = Vec::new();
    if references.try_reserve(1).is_err() {
        reserved.abort(handler);
        return Err(NO_MEMORY.into());
    }
    let allocation = match crate::win32k_subsystem::try_allocate_root_provider_pool_allocation(DESCRIPTOR_SIZE) {
        Ok(allocation) => allocation,
        Err(error) => {
            reserved.abort(handler);
            return Err((match error {
                crate::win32k_subsystem::RootPoolError::BusyNoEffect => BUSY,
                crate::win32k_subsystem::RootPoolError::InvalidIdentity => INVALID,
                crate::win32k_subsystem::RootPoolError::InsufficientResources => NO_MEMORY,
                crate::win32k_subsystem::RootPoolError::Indeterminate => FAILED,
            }).into());
        }
    };
    let address = allocation.address();
    let row = {
        let rows = &mut *core::ptr::addr_of_mut!(OBJECTS);
        rows.push(Box::new(Object {
            allocation: Some(allocation), address, physical, vspace: Cap::default(), references,
            maps: Vec::new(), clients: Vec::new(), published: false, retiring: false, uncertain: false,
        }));
        &mut **rows.last_mut().unwrap() as *mut Object
    };
    let (reference, _, _) = match reserved.into_object_reference(handler) {
        Ok(value) => value,
        Err(status) => {
            (*row).retiring = true; note_cleanup();
            let _ = retire_object(row);
            return Err(status.into());
        }
    };
    (*row).references.push(reference);
    let Some(slot) = try_alloc_slot() else {
        if abort(handler as *mut _, address, physical).is_err() {
            (*row).uncertain = true;
            return Err(PrepareFailure::EffectUncertain { address });
        }
        return Err(NO_MEMORY.into());
    };
    (*row).vspace.slot = slot;
    (*row).uncertain = true;
    let error = copy_cap_into_r(physical.pml4, slot);
    if error != 0 { return Err(PrepareFailure::EffectUncertain { address }); }
    (*row).vspace.created = true;
    (*row).uncertain = false;
    Ok(address)
}

/// DriverEntry owns no ExecNtHandler or native process handle. Its authenticated physical
/// provider creates the same canonical Section object and exact table reference that the live
/// service will later adopt in place. Failure after a native effect keeps this object pinned.
pub(crate) unsafe fn prepare_bootstrap(
    identity: nt_memory_manager::SectionIdentity,
    physical: runtime::PhysicalSource,
) -> Result<u64, PrepareFailure> {
    let _durable = crate::allocator::enter_durable();
    let sections = table(core::ptr::null_mut())?;
    if provider_identity(physical).is_err() || physical.pml4 == 0 {
        (&mut *sections).clear_section(identity.index());
        return Err(NOT_SUPPORTED.into());
    }
    let Some(reference) = (&mut *sections).retain_section(identity) else {
        (&mut *sections).clear_section(identity.index());
        return Err(NO_MEMORY.into());
    };
    prepare_reference(core::ptr::null_mut(), sections, reference, physical)
}

/// The object of the Section that `reference` keeps. The object owns the reference from here on.
unsafe fn prepare_reference(
    handler: *mut ExecNtHandler,
    sections: *mut GenericSectionTable,
    reference: SectionReference,
    physical: runtime::PhysicalSource,
) -> Result<u64, PrepareFailure> {
    if (&mut *core::ptr::addr_of_mut!(OBJECTS)).try_reserve(1).is_err() {
        assert!((&mut *sections).release_section_reference(reference));
        return Err(NO_MEMORY.into());
    }
    let mut references = Vec::new();
    if references.try_reserve(1).is_err() {
        assert!((&mut *sections).release_section_reference(reference));
        return Err(NO_MEMORY.into());
    }
    let allocation = match crate::win32k_subsystem::try_allocate_root_provider_pool_allocation(DESCRIPTOR_SIZE) {
        Ok(allocation) => allocation,
        Err(error) => {
            assert!((&mut *sections).release_section_reference(reference));
            return Err((match error {
                crate::win32k_subsystem::RootPoolError::BusyNoEffect => BUSY,
                crate::win32k_subsystem::RootPoolError::InvalidIdentity => INVALID,
                crate::win32k_subsystem::RootPoolError::InsufficientResources => NO_MEMORY,
                crate::win32k_subsystem::RootPoolError::Indeterminate => FAILED,
            }).into());
        }
    };
    let address = allocation.address();
    references.push(reference);
    let row = {
        let rows = &mut *core::ptr::addr_of_mut!(OBJECTS);
        rows.push(Box::new(Object {
            allocation: Some(allocation), address, physical, vspace: Cap::default(), references,
            maps: Vec::new(), clients: Vec::new(), published: false, retiring: false, uncertain: false,
        }));
        &mut **rows.last_mut().unwrap() as *mut Object
    };
    let Some(slot) = try_alloc_slot() else {
        if abort(handler, address, physical).is_err() {
            (*row).uncertain = true;
            return Err(PrepareFailure::EffectUncertain { address });
        }
        return Err(NO_MEMORY.into());
    };
    (*row).vspace.slot = slot;
    (*row).uncertain = true;
    if copy_cap_into_r(physical.pml4, slot) != 0 {
        return Err(PrepareFailure::EffectUncertain { address });
    }
    (*row).vspace.created = true;
    (*row).uncertain = false;
    Ok(address)
}

pub(crate) unsafe fn publish(address: u64, physical: runtime::PhysicalSource) -> Result<(), u32> {
    let row = object(address, physical)?;
    if (*row).published || (*row).retiring || (*row).uncertain || (*row).references.len() != 1 {
        return Err(INVALID);
    }
    (*row).published = true;
    Ok(())
}

pub(crate) unsafe fn reference(
    handler: *mut ExecNtHandler, address: u64, physical: runtime::PhysicalSource,
) -> Result<u64, u32> {
    let _durable = crate::allocator::enter_durable();
    let row = object(address, physical)?;
    if !(*row).published || (*row).retiring || (*row).uncertain { return Err(INVALID); }
    let source = (*row).references.last().copied().ok_or(INVALID)?;
    (*row).references.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let token = (&mut *table(handler)?).retain_section_reference(source).ok_or(NO_MEMORY)?;
    (*row).references.push(token);
    Ok((*row).references.len() as u64)
}

/// `ObReferenceObjectByHandle` for `MmSectionObjectType`: the object and the handle's access.
pub(crate) unsafe fn reference_handle(
    handler: *mut ExecNtHandler,
    physical: runtime::PhysicalSource,
    caller: nt_process::native_handle::NativeHandleCaller,
    handle: u64,
    desired_access: u32,
    user_mode: bool,
) -> Result<(u64, u64), PrepareFailure> {
    let _durable = crate::allocator::enter_durable();
    if user_mode && nt_process::native_handle::names_kernel_table(handle) {
        return Err(INVALID.into());
    }
    let named = (*handler).pm.lookup_native_section_handle(caller, handle)?;
    if user_mode && desired_access & !named.granted_access() != 0 {
        return Err(nt_process::STATUS_ACCESS_DENIED.into());
    }
    let granted = u64::from(named.granted_access());
    // Image Sections have their own store and no kernel object here.
    if crate::native_image_sections::NativeImageSectionId::from_section_id(named.section()).is_some() {
        return Err(NOT_SUPPORTED.into());
    }
    let sections = table(handler)?;
    let identity = (&*sections).section_identity(named.section() as usize).ok_or(INVALID)?;
    let existing = (&*core::ptr::addr_of!(OBJECTS)).iter()
        .find(|row| row.published && !row.retiring && !row.uncertain
            && row.physical.domain == physical.domain && row.physical.pml4 == physical.pml4
            && row.references.last().is_some_and(|held| held.identity() == identity))
        .map(|row| row.address);
    if let Some(address) = existing {
        reference(handler, address, physical)?;
        return Ok((address, granted));
    }
    provider_identity(physical)?;
    if physical.pml4 == 0 { return Err(INVALID.into()); }
    let held = (&mut *sections).retain_section(identity).ok_or(NO_MEMORY)?;
    let address = prepare_reference(handler, sections, held, physical)?;
    publish(address, physical).expect("a new Section object is unpublished");
    Ok((address, granted))
}

/// `ObOpenObjectByPointer` for an unnamed data Section, which has no descriptor to check.
pub(crate) unsafe fn open_handle(
    handler: *mut ExecNtHandler,
    physical: runtime::PhysicalSource,
    caller: nt_process::native_handle::NativeHandleCaller,
    address: u64,
    desired_access: u32,
    attributes: u32,
) -> Result<u64, u32> {
    let row = object(address, physical)?;
    if !(*row).published || (*row).retiring || (*row).uncertain { return Err(INVALID); }
    let held = (*row).references.last().copied().ok_or(INVALID)?;
    let section = held.identity().index() as nt_process::SectionId;
    if (*handler).named_data_section_descriptor(section).is_some() { return Err(NOT_SUPPORTED); }
    let granted = nt_security::NamedObjectType::Section.creator_access(desired_access);
    (*handler).open_section_reference_handle(caller, held, granted, attributes)
}

pub(crate) unsafe fn dereference(
    handler: *mut ExecNtHandler, address: u64, physical: runtime::PhysicalSource,
) -> Result<u64, u32> {
    let row = object(address, physical)?;
    if !(*row).published || (*row).retiring || (*row).uncertain { return Err(INVALID); }
    let token = (*row).references.last().copied().ok_or(INVALID)?;
    if !(&mut *table(handler)?).release_section_reference(token) { return Err(INVALID); }
    let _ = (*row).references.pop();
    let remaining = (*row).references.len() as u64;
    if remaining == 0 {
        (*row).retiring = true; note_cleanup();
        // The lease is consumed. Deferred physical cleanup stays owned, never asks for replay.
        let _ = retire_object(row);
    }
    Ok(remaining)
}

pub(crate) unsafe fn abort(
    handler: *mut ExecNtHandler, address: u64, physical: runtime::PhysicalSource,
) -> Result<(), u32> {
    let row = object(address, physical)?;
    if (*row).published || (*row).uncertain || !(*row).maps.is_empty()
        || !(*row).clients.is_empty() { return Err(BUSY); }
    let sections = table(handler)?;
    while let Some(token) = (*row).references.last().copied() {
        if !(&mut *sections).release_section_reference(token) { return Err(INVALID); }
        let _ = (*row).references.pop();
    }
    (*row).retiring = true; note_cleanup();
    let _ = retire_object(row);
    Ok(())
}

unsafe fn choose_base(physical: runtime::PhysicalSource, span: u64) -> Option<u64> {
    let mut base = VIEW_START;
    loop {
        let end = base.checked_add(span).filter(|end| *end <= VIEW_END)?;
        let next = (&*core::ptr::addr_of!(OBJECTS)).iter()
            .filter(|object| object.physical.domain == physical.domain)
            .flat_map(|object| object.maps.iter())
            .filter(|mapping| mapping.view.base < end && base < mapping.view.base + mapping.span)
            .map(|mapping| mapping.view.base + mapping.span).max();
        match next { Some(next) => base = next, None => return Some(base) }
    }
}

fn rights(protection: u32) -> Result<u64, u32> {
    match protection & 0xff {
        0x02 => Ok(RO_NX),
        0x04 => Ok(RW_NX),
        0x20 => Ok(2),
        0x40 => Ok(3),
        _ => Err(NOT_SUPPORTED), // No silent read-only substitute for COW/no-access views.
    }
}

#[derive(Clone, Copy)]
pub(crate) struct PreparedMap {
    pub(crate) address: u64,
    pub(crate) physical: runtime::PhysicalSource,
    pub(crate) section: nt_memory_manager::SectionIdentity,
    pub(crate) backing: GenericSection,
    pub(crate) view: ProviderSectionView,
    pub(crate) base: u64,
    pub(crate) size: u64,
    pub(crate) pages: usize,
    rights: u64,
}

unsafe fn prepared_mapping(prepared: PreparedMap) -> Result<(*mut Object, *mut Mapping), u32> {
    let row = object(prepared.address, prepared.physical)?;
    if !(*row).published || (*row).retiring || (*row).uncertain { return Err(INVALID); }
    let mapping = (*row).maps.iter_mut().find(|mapping| mapping.view == prepared.view
        && !mapping.published && !mapping.retiring && !mapping.uncertain)
        .map(|mapping| &mut **mapping as *mut Mapping).ok_or(INVALID)?;
    Ok((row, mapping))
}

/// Reserve an unpublished provider view and all receipt storage before any page fill.
pub(crate) unsafe fn prepare_map(
    handler: *mut ExecNtHandler, address: u64, physical: runtime::PhysicalSource,
    requested_size: u64, caller: nt_process::native_handle::NativeHandleCaller,
) -> Result<PreparedMap, u32> {
    let _durable = crate::allocator::enter_durable();
    let row = object(address, physical).map_err(|status| map_failure(b"object-owner", address, status))?;
    if !(*row).published || (*row).retiring || (*row).uncertain {
        return Err(map_failure(b"publication-state", address, INVALID));
    }
    let identity = (*row).references.last().copied()
        .ok_or_else(|| map_failure(b"object-reference", address, INVALID))?.identity();
    let sections = table(handler).map_err(|status| map_failure(b"section-table", address, status))?;
    let section = (&*sections).section(identity.index()).filter(|_| {
        (&*sections).section_identity(identity.index()) == Some(identity)
    }).ok_or_else(|| map_failure(b"section-identity", address, INVALID))?;
    let provenance = if handler.is_null() {
        crate::provider_section_receipts::capture_bootstrap_mapping_provenance(identity, section)
    } else {
        crate::provider_section_receipts::capture_mapping_provenance(
            &*handler, caller, identity, section,
        )
    };
    let size = if requested_size == 0 { section.size } else { requested_size };
    if size == 0 || size > section.size { return Err(0xc000_001f); }
    let rights = rights(section.protection)?;
    let rounded = size.checked_add(0xfff).ok_or(NO_MEMORY)? & !0xfff;
    let span = rounded.checked_add(TABLE_SIZE - 1).ok_or(NO_MEMORY)? & !(TABLE_SIZE - 1);
    let base = choose_base(physical, span).ok_or(NO_MEMORY)?;
    let mut frames = Vec::new();
    frames.try_reserve_exact((rounded / 0x1000) as usize).map_err(|_| NO_MEMORY)?;
    frames.resize((rounded / 0x1000) as usize, Cap::default());
    let mut tables = Vec::new();
    tables.try_reserve_exact((span / TABLE_SIZE) as usize).map_err(|_| NO_MEMORY)?;
    tables.resize((span / TABLE_SIZE) as usize, Cap::default());
    (*row).maps.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let view = (&mut *sections).map_provider_view(provider_identity(physical)?, identity, base, rounded, 0)
        .ok_or(NO_MEMORY)?;
    (*row).maps.push(Box::new(Mapping {
        view, provenance, span, frames, tables, published: false, retiring: false, uncertain: false,
    }));
    let prepared = PreparedMap { address, physical, section: identity, backing: section,
        view, base, size, pages: (rounded / 0x1000) as usize, rights };
    Ok(prepared)
}

/// The kernel answered with an error, so it did nothing: the caps recorded so far are exact and
/// the mapping can be retired.
unsafe fn refused(mapping: *mut Mapping, status: u32) -> Result<(), u32> {
    (*mapping).uncertain = false;
    Err(status)
}

pub(crate) unsafe fn map_prepared_tables(
    prepared: PreparedMap,
) -> Result<(), u32> {
    let (row, mapping) = prepared_mapping(prepared)?;
    for index in 0..(*mapping).tables.len() {
        let table = prepared.base + index as u64 * TABLE_SIZE;
        if !crate::win32k_glue::ensure_w32_upper_paging(table, (*row).vspace.slot) {
            return Err(NO_MEMORY);
        }
        let Some(slot) = try_alloc_slot() else { return Err(NO_MEMORY); };
        (&mut (*mapping).tables)[index].slot = slot;
        (*mapping).uncertain = true;
        if untyped_retype_r(CAP_INIT_UNTYPED, OBJ_X86_PAGE_TABLE, PAGING_BITS, 1, slot) != 0 {
            return refused(mapping, NO_MEMORY);
        }
        (&mut (*mapping).tables)[index].created = true;
        (*mapping).uncertain = false;
        (*mapping).uncertain = true;
        if paging_struct_map_r(slot, LBL_X86_PAGE_TABLE_MAP, table, (*row).vspace.slot) != 0 {
            return refused(mapping, FAILED);
        }
        (&mut (*mapping).tables)[index].mapped = true;
        (*mapping).uncertain = false;
    }
    Ok(())
}

pub(crate) unsafe fn map_prepared_frame(
    handler: *mut ExecNtHandler, prepared: PreparedMap, index: usize, frame: u64,
) -> Result<(), u32> {
    let sections = table(handler)?;
    if index >= prepared.pages || (&*sections).section_identity(prepared.section.index()) != Some(prepared.section)
        || (&*sections).provider_view_for_page(prepared.view.owner,
            prepared.base + index as u64 * 0x1000) != Some(prepared.view)
    { return Err(INVALID); }
    let (row, mapping) = prepared_mapping(prepared)?;
    if (&(*mapping).frames)[index].slot != 0 { return Err(INVALID); }
    let slot = try_alloc_slot().ok_or(NO_MEMORY)?;
    (&mut (*mapping).frames)[index].slot = slot;
    (*mapping).uncertain = true;
    if copy_cap_into_r(frame, slot) != 0 { return refused(mapping, FAILED); }
    (&mut (*mapping).frames)[index].created = true;
    (*mapping).uncertain = false;
    (*mapping).uncertain = true;
    if page_map_r(slot, prepared.base + index as u64 * 0x1000,
        prepared.rights, (*row).vspace.slot) != 0 { return refused(mapping, FAILED); }
    (&mut (*mapping).frames)[index].mapped = true;
    (*mapping).uncertain = false;
    Ok(())
}

pub(crate) unsafe fn publish_map(
    handler: *mut ExecNtHandler, prepared: PreparedMap,
) -> Result<(u64, u64), u32> {
    let sections = table(handler)?;
    if (&*sections).section_identity(prepared.section.index()) != Some(prepared.section)
        || (*sections).provider_view_for_page(prepared.view.owner, prepared.base) != Some(prepared.view)
    { return Err(INVALID); }
    let (row, mapping) = prepared_mapping(prepared)?;
    if (*mapping).frames.iter().any(|cap| !cap.mapped || cap.uncertain) { return Err(BUSY); }
    (*mapping).published = true;
    crate::provider_section_receipts::map_published(
        capture_retirement(row, mapping), prepared.size, prepared.pages as u64);
    Ok((prepared.base, prepared.size))
}

unsafe fn retire_prepared_map(
    handler: *mut ExecNtHandler, prepared: PreparedMap, published: bool,
) -> Result<(), u32> {
    let sections = table(handler)?;
    let row = match object(prepared.address, prepared.physical) {
        Ok(row) => row,
        Err(status) => {
            // The autonomous retirement drain may have completed after a previous
            // no-effect refusal. The exact view's absence proves its caps retired.
            return if (&*sections).provider_view_for_page(prepared.view.owner, prepared.base)
                != Some(prepared.view) { Ok(()) } else { Err(status) };
        }
    };
    let Some(index) = (*row).maps.iter().position(|mapping| mapping.view == prepared.view) else {
        return if (&*sections).provider_view_for_page(prepared.view.owner, prepared.base)
            != Some(prepared.view) { Ok(()) } else { Err(INVALID) };
    };
    let mapping = &mut *(&mut (*row).maps)[index] as *mut Mapping;
    if (*mapping).published != published || (*mapping).uncertain { return Err(BUSY); }
    (*mapping).retiring = true; note_cleanup();
    let receipt = capture_retirement(row, mapping);
    retire_mapping(sections, mapping)?;
    if published { crate::provider_section_receipts::unmap_retired(receipt); }
    (*row).maps.swap_remove(index);
    if (*row).retiring { let _ = retire_object(row); }
    Ok(())
}

pub(crate) unsafe fn abort_map(
    handler: *mut ExecNtHandler, prepared: PreparedMap,
) -> Result<(), u32> { retire_prepared_map(handler, prepared, false) }

pub(crate) unsafe fn retire_cancelled_map(
    handler: *mut ExecNtHandler, prepared: PreparedMap,
) -> Result<(), u32> { retire_prepared_map(handler, prepared, true) }

/// Synchronous provider maps are used only when every backing operation is proven inline.
/// Routed maps use the retained `provider_section_map_work` continuation instead.
pub(crate) unsafe fn map(
    handler: *mut ExecNtHandler, address: u64, physical: runtime::PhysicalSource, requested_size: u64,
    caller: nt_process::native_handle::NativeHandleCaller,
) -> Result<(u64, u64), u32> {
    let prepared = prepare_map(handler, address, physical, requested_size, caller)?;
    // DriverEntry maps only its anonymous bootstrap Section. A routed backing
    // needs the retained provider Reply/IRP continuation in the live service.
    if prepared.backing.backing.routed_lease.is_some() {
        let _ = abort_map(handler, prepared);
        return Err(NOT_SUPPORTED);
    }
    if let Err(status) = map_prepared_tables(prepared) {
        let _ = abort_map(handler, prepared);
        return Err(status);
    }
    let sections = table(handler)?;
    for index in 0..prepared.pages {
        let frame = match crate::service_sec_image::service_generic_section_frame(
            sections, prepared.section.index(), prepared.section, prepared.backing, index as u64,
            EXECUTIVE_WIN32K_SCRATCH_BASE, false,
        ) {
            Ok(frame) => frame,
            Err(status) => { let _ = abort_map(handler, prepared); return Err(status); }
        };
        if let Err(status) = map_prepared_frame(handler, prepared, index, frame) {
            let _ = abort_map(handler, prepared);
            return Err(status);
        }
    }
    publish_map(handler, prepared)
}

/// Map the exact canonical provider Section pages into a live GUI process. This is a separate
/// client alias from the provider's kernel VA; its VAD, copied leaf caps, and Section lease remain
/// owned together until an exact unmap or process-generation retirement.
pub(crate) unsafe fn map_client(
    handler: *mut ExecNtHandler,
    address: u64,
    physical: runtime::PhysicalSource,
    eprocess: u64,
    requested_size: u64,
    protection: u32,
) -> Result<(u64, u64), u32> {
    let _durable = crate::allocator::enter_durable();
    let row = object(address, physical)?;
    if !(*row).published || (*row).retiring || (*row).uncertain || eprocess == 0 {
        return Err(INVALID);
    }
    let pid = (*handler).pm.pid_for_kernel_process_object(eprocess).ok_or(INVALID)?;
    let pi = (*handler).pi_for_pid(pid).ok_or(INVALID)?;
    let process = (*handler).capture_process_identity(pi).ok_or(INVALID)?;
    let source = (*row).maps.iter().find(|mapping| mapping.published && !mapping.retiring
        && !mapping.uncertain).ok_or(INVALID)?;
    let source = &**source as *const Mapping;
    let sections = table(handler)?;
    let identity = (*source).view.section;
    let section = (&*sections).section(identity.index()).filter(|_| {
        (&*sections).section_identity(identity.index()) == Some(identity)
    }).ok_or(INVALID)?;
    if requested_size != 0 && requested_size != section.size {
        return Err(0xc000_001f); // Partial views need their own offset/extent ledger.
    }
    if protection != 0x02 && protection != 0x04 {
        return Err(NOT_SUPPORTED);
    }
    if protection == 0x04 && section.protection != 0x04 {
        return Err(NOT_SUPPORTED);
    }
    let client_rights = rights(protection)?;
    if let Some(existing) = (*row).clients.iter_mut().find(|client| client.pi == pi
        && client.process == process && client.eprocess == eprocess) {
        if !existing.retiring && !existing.uncertain && existing.alias.is_some()
            && existing.pages.first().is_some_and(|page| page.request.rights == client_rights)
            && existing.references != u64::MAX {
            existing.references += 1;
            return Ok((existing.base, existing.size));
        }
        return Err(BUSY);
    }
    let rounded = section.size.checked_add(0xfff).ok_or(NO_MEMORY)? & !0xfff;
    if rounded == 0 || rounded > (*source).view.size
        || (*source).frames.len() < (rounded / 0x1000) as usize
    { return Err(0xc000_001f); }
    let clients = &mut (*row).clients;
    clients.try_reserve(1).map_err(|_| NO_MEMORY)?;
    let mut pages = Vec::new();
    pages.try_reserve_exact((rounded / 0x1000) as usize).map_err(|_| NO_MEMORY)?;
    clients.push(Box::new(ClientMapping {
        eprocess, pi, process, pml4: 0, base: 0, size: 0, alias: None,
        pages, references: 0, retiring: false, uncertain: false,
    }));
    let client = &mut **clients.last_mut().unwrap() as *mut ClientMapping;
    let (target_pi, target_process, pml4, base, span) =
        match (*handler).reserve_provider_section_client_view(eprocess, rounded, protection) {
            Ok(value) => value,
            Err(status) => {
                clients.pop();
                return Err(status);
            }
        };
    (*client).pml4 = pml4;
    (*client).base = base;
    (*client).size = span;
    if target_pi != pi || target_process != process || span != rounded {
        // The VAD belongs to the identity returned by the reservation authority, even if
        // process lookup changed between the two reads. Retire that exact owner now or leave
        // it for its generation's process cleanup.
        (*client).pi = target_pi;
        (*client).process = target_process;
        (*client).retiring = true;
        if retire_client(handler, sections, client, false).is_ok() { clients.pop(); }
        return Err(INVALID);
    }
    let Some(alias) = (&mut *sections).map_client_alias_of_provider_view(
        (*source).view, pi, process, base, span,
    ) else {
        (*client).retiring = true;
        if retire_client(handler, sections, client, false).is_ok() {
            clients.pop();
        }
        return Err(NO_MEMORY);
    };
    (*client).alias = Some(alias);
    for index in 0..(rounded / 0x1000) as usize {
        let frame = (&(*source).frames)[index].slot;
        if frame == 0 || !(&(*source).frames)[index].mapped {
            (*client).retiring = true;
            if retire_client(handler, sections, client, false).is_ok() { clients.pop(); }
            return Err(INVALID);
        }
        let page = base + index as u64 * 0x1000;
        let request = ProviderAliasRequest {
            pi, process, page, pml4, source_frame: frame, rights: client_rights,
        };
        (*client).pages.push(ClientPage { request, handle: None });
        // Page tables cover aligned 2 MiB ranges; the VAD base need not be 2 MiB aligned.
        if index == 0 || (page & !0x1f_ffff) != ((page - 0x1000) & !0x1f_ffff) {
            if crate::ensure_process_user_page_table(&mut *handler, pi, page, pml4).is_err() {
                (*client).retiring = true;
                if retire_client(handler, sections, client, false).is_ok() { clients.pop(); }
                return Err(NO_MEMORY);
            }
        }
        match crate::win32k_glue::map_provider_section_client_page(request) {
            Ok(handle) => (&mut (*client).pages)[index].handle = Some(handle),
            Err(_) => {
                (&mut (*client).pages)[index].handle =
                    crate::win32k_glue::provider_section_client_page_handle(request);
                (*client).retiring = true;
                (*client).uncertain = (&(*client).pages)[index].handle.is_none();
                if !(*client).uncertain && retire_client(handler, sections, client, false).is_ok() {
                    clients.pop();
                }
                return Err(NO_MEMORY);
            }
        }
    }
    (*client).references = 1;
    Ok((base, section.size))
}

unsafe fn retire_client(
    handler: *mut ExecNtHandler,
    sections: *mut GenericSectionTable,
    client: *mut ClientMapping,
    caps_released_with_process: bool,
) -> Result<(), u32> {
    // A page-map failure without a recoverable exact handle may have taken effect.
    // Only whole-process cap-bank retirement can prove its leaves have gone away.
    if (*client).uncertain && !caps_released_with_process { return Err(BUSY); }
    (*client).retiring = true;
    for page in (*client).pages.iter_mut().rev() {
        if !caps_released_with_process {
            let handle = page.handle.or_else(|| {
                crate::win32k_glue::provider_section_client_page_handle(page.request)
            });
            if let Some(handle) = handle {
                crate::win32k_glue::unmap_provider_section_client_page(page.request, handle)
                    .map_err(|_| BUSY)?;
            }
        }
        page.handle = None;
    }
    if (*client).base != 0 {
        (*handler).retire_provider_section_client_view(
            (*client).pi, (*client).process, (*client).base, (*client).size,
        )?;
        (*client).base = 0;
    }
    // The Section lease outlives the client VAD even when VAD retirement fails. Once the
    // VAD is gone, the retained alias can be retired without leaving a live mapping unleased.
    if let Some(alias) = (*client).alias {
        if (&mut *sections).unmap_provider_client_alias_exact(alias) != Some(alias) {
            return Err(INVALID);
        }
        (*client).alias = None;
    }
    Ok(())
}

pub(crate) unsafe fn unmap_client(
    handler: *mut ExecNtHandler,
    physical: runtime::PhysicalSource,
    eprocess: u64,
    base: u64,
) -> Result<(), u32> {
    let sections = table(handler)?;
    let rows = &mut *core::ptr::addr_of_mut!(OBJECTS);
    let (row, index) = rows.iter_mut().filter(|row| row.physical.domain == physical.domain
        && row.physical.pml4 == physical.pml4)
        .find_map(|row| row.clients.iter().position(|client| client.eprocess == eprocess
            && client.base == base && client.base != 0)
            .map(|index| (&mut **row as *mut Object, index))).ok_or(INVALID)?;
    let client = &mut *(&mut (*row).clients)[index] as *mut ClientMapping;
    let pid = (*handler).pm.pid_for_kernel_process_object(eprocess).ok_or(INVALID)?;
    if (*handler).pm_pid_for_pi((*client).pi) != Some(pid)
        || (*handler).capture_process_identity((*client).pi) != Some((*client).process)
    { return Err(INVALID); }
    if (*client).references > 1 && !(*client).retiring {
        (*client).references -= 1;
        return Ok(());
    }
    retire_client(handler, sections, client, false)?;
    (*row).clients.swap_remove(index);
    if (*row).retiring { let _ = retire_object(row); }
    Ok(())
}

/// Resolve the exact live client alias to a fully published provider mapping.
unsafe fn published_source_for_client_alias(
    handler: *const ExecNtHandler,
    pi: usize,
    client_base: u64,
) -> Option<(*const Mapping, u64)> {
    let process = (*handler).capture_process_identity(pi)?;
    let sections = table(handler as *mut ExecNtHandler).ok()?;
    (&*core::ptr::addr_of!(OBJECTS)).iter().find_map(|row| {
        if !row.published || row.retiring || row.uncertain { return None; }
        row.clients.iter().find_map(|client| {
            let alias = client.alias?;
            if client.pi != pi || client.process != process || client.base != client_base
                || client.retiring || client.uncertain
                || (&*sections).provider_client_alias_at(pi, process, client_base) != Some(alias)
            { return None; }
            row.maps.iter().find(|mapping| mapping.view == alias.source
                && mapping.published && !mapping.retiring && !mapping.uncertain)
                .and_then(|mapping| (&*sections).section(alias.source.section.index())
                    .filter(|section| (&*sections).section_identity(
                        alias.source.section.index()) == Some(alias.source.section)
                        && mapping.view.size >= section.size)
                    .map(|section| (&**mapping as *const Mapping, section.size)))
        })
    })
}

/// Resolve a pointer read from the real client's PEB to its exact mapped Section. The return
/// value is the coherent provider server view, never inferred from the client's VA or byte size.
pub(crate) unsafe fn server_view_for_client_alias(
    handler: *const ExecNtHandler,
    pi: usize,
    client_base: u64,
) -> Option<(u64, u64)> {
    let (mapping, size) = published_source_for_client_alias(handler, pi, client_base)?;
    Some(((*mapping).view.base, size))
}

/// Copy a bounded range from the Section's root-owned frame caps into local diagnostic bytes.
/// The provider VA is not mapped in the executive. The source caps and extent are captured
/// before temporary read-only aliases perform any kernel calls; no guest bytes are written.
pub(crate) unsafe fn copy_published_client_alias_bytes(
    handler: *const ExecNtHandler,
    pi: usize,
    client_base: u64,
    offset: u64,
    output: &mut [u8],
    scratch_base: u64,
) -> Option<u64> {
    if output.is_empty() || output.len() > 24 || scratch_base == 0 {
        return None;
    }
    let (mapping, size) = published_source_for_client_alias(handler, pi, client_base)?;
    let end = offset.checked_add(output.len() as u64)?;
    if end > size { return None; }
    let first_page = (offset / 0x1000) as usize;
    let last_page = ((end - 1) / 0x1000) as usize;
    if last_page > first_page + 1 { return None; }
    let caps = {
        let mapping = &*mapping;
        let mut caps = [0u64; 2];
        for (index, page) in (first_page..=last_page).enumerate() {
            let cap = mapping.frames.get(page)?;
            if !cap.mapped || cap.uncertain || cap.slot == 0 { return None; }
            caps[index] = cap.slot;
        }
        caps
    };
    // All Section ledger borrows end before the temporary alias maps a copied cap.
    let mut copied = 0usize;
    while copied < output.len() {
        let at = offset + copied as u64;
        let within = (at & 0xfff) as usize;
        let chunk = (0x1000 - within).min(output.len() - copied);
        let cap = caps[(at / 0x1000) as usize - first_page];
        crate::temporary_frame_alias::with_scratch_range(
            cap, scratch_base, within..within + chunk, false, |alias| {
                core::ptr::copy_nonoverlapping(
                    alias as *const u8, output.as_mut_ptr().add(copied), chunk);
            },
        ).ok()?;
        copied += chunk;
    }
    Some(size)
}

/// Called after the process-generation cap bank proves every copied alias leaf retired.
/// The Section and VAD ledgers can then release their matching exact client lease.
pub(crate) unsafe fn retire_client_aliases_for_process(
    handler: *mut ExecNtHandler,
    pi: usize,
    process: nt_types::ProcessIdentity,
) -> Result<(), u32> {
    if !crate::win32k_glue::win32k_client_cap_bank_is_empty(pi)
        || (*handler).capture_process_identity(pi) != Some(process)
    { return Err(INVALID); }
    let sections = table(handler)?;
    loop {
        let rows = &mut *core::ptr::addr_of_mut!(OBJECTS);
        let Some((row, index)) = rows.iter_mut().find_map(|row| {
            row.clients.iter().position(|client| client.pi == pi && client.process == process)
                .map(|index| (&mut **row as *mut Object, index))
        }) else { return Ok(()); };
        let client = &mut *(&mut (*row).clients)[index] as *mut ClientMapping;
        retire_client(handler, sections, client, true)?;
        (*row).clients.swap_remove(index);
        if (*row).retiring { let _ = retire_object(row); }
    }
}

unsafe fn retire_cap(cap: &mut Cap) -> Result<(), u32> {
    if cap.uncertain { return Err(BUSY); }
    if cap.slot == 0 { return Ok(()); }
    if cap.created {
        cap.uncertain = true;
        if cnode_delete_recycle_r(cap.slot) != 0 { return Err(FAILED); }
    } else {
        recycle_deleted_root_slot(cap.slot);
    }
    *cap = Cap::default();
    Ok(())
}

unsafe fn retire_mapping(sections: *mut GenericSectionTable, mapping: *mut Mapping) -> Result<(), u32> {
    if (*mapping).uncertain { return Err(BUSY); }
    for cap in (*mapping).frames.iter_mut().rev() {
        if cap.mapped {
            (*mapping).uncertain = true;
            if page_unmap_r(cap.slot) != 0 { return Err(FAILED); }
            cap.mapped = false;
            (*mapping).uncertain = false;
        }
        (*mapping).uncertain = true;
        retire_cap(cap)?;
        (*mapping).uncertain = false;
    }
    for cap in (*mapping).tables.iter_mut().rev() {
        (*mapping).uncertain = true;
        retire_cap(cap)?;
        (*mapping).uncertain = false;
    }
    if (&mut *sections).unmap_provider_view_exact((*mapping).view) != Some((*mapping).view) {
        return Err(INVALID);
    }
    // Removing a writable routed view marks the pages it could write modified.
    crate::service_sec_image::section_writeback_work::request_scan();
    Ok(())
}

unsafe fn capture_retirement(
    row: *const Object,
    mapping: *const Mapping,
) -> Option<crate::provider_section_receipts::RetirementReceipt> {
    if !(*mapping).published { return None; }
    let native = (*row).allocation?.packet_lease().native_identity();
    let provider = provider_identity((*row).physical).ok()?;
    Some(crate::provider_section_receipts::RetirementReceipt {
        pointer: (*row).address,
        native_generation: native.allocation_generation,
        view_generation: (*mapping).view.generation,
        provider_domain: provider.domain,
        provider_generation: provider.generation,
        base: (*mapping).view.base,
        remaining_references: (*row).references.len() as u64,
        provenance: (*mapping).provenance,
    })
}

pub(crate) unsafe fn unmap(
    handler: *mut ExecNtHandler, base: u64, physical: runtime::PhysicalSource,
) -> Result<Option<crate::provider_section_receipts::RetirementReceipt>, u32> {
    let sections = table(handler)?;
    let (row, index) = (&mut *core::ptr::addr_of_mut!(OBJECTS)).iter_mut()
        .filter(|row| row.physical.domain == physical.domain && row.physical.pml4 == physical.pml4)
        .find_map(|row| row.maps.iter().position(|mapping| mapping.view.base == base && mapping.published && !mapping.retiring)
            .map(|index| (&mut **row as *mut Object, index))).ok_or(INVALID)?;
    let mapping = &mut *(&mut (*row).maps)[index] as *mut Mapping;
    if (*row).clients.iter().any(|client| client.alias.is_some_and(|alias| {
        alias.source == (*mapping).view
    })) { return Err(BUSY); }
    (*mapping).retiring = true; note_cleanup();
    let receipt = capture_retirement(row, mapping);
    retire_mapping(sections, mapping)?;
    crate::provider_section_receipts::unmap_retired(receipt);
    (*row).maps.swap_remove(index);
    if (*row).retiring { let _ = retire_object(row); }
    Ok(receipt)
}

unsafe fn retire_object(row: *mut Object) -> Result<(), u32> {
    if !(*row).can_retire() { return Err(BUSY); }
    (*row).uncertain = true;
    retire_cap(&mut (*row).vspace)?;
    (*row).uncertain = false;
    if let Some(allocation) = (*row).allocation {
        match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(allocation) {
            Ok(()) => {},
            Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
                note_cleanup();
                return Err(BUSY);
            }
            Err(_) => { (*row).uncertain = true; return Err(FAILED); }
        }
        (*row).allocation = None;
    }
    let rows = &mut *core::ptr::addr_of_mut!(OBJECTS);
    let index = rows.iter().position(|candidate| core::ptr::eq(&**candidate, row)).ok_or(INVALID)?;
    rows.swap_remove(index);
    Ok(())
}

/// Retry known incomplete cleanup only; uncertain effects keep every exact owner quarantined.
pub(crate) unsafe fn redrive(handler: *mut ExecNtHandler) {
    if !CLEANUP.load(Ordering::Acquire) { return; }
    let Ok(sections) = table(handler) else { return; };
    let mut cursor = 0;
    while cursor < (&*core::ptr::addr_of!(OBJECTS)).len() {
        let row = &mut *(&mut *core::ptr::addr_of_mut!(OBJECTS))[cursor] as *mut Object;
        let mut index = 0;
        while index < (*row).maps.len() {
            let mapping = &mut *(&mut (*row).maps)[index] as *mut Mapping;
            let receipt = capture_retirement(row, mapping);
            if (*mapping).retiring && !(*mapping).uncertain && retire_mapping(sections, mapping).is_ok() {
                crate::provider_section_receipts::unmap_retired(receipt);
                (*row).maps.swap_remove(index);
            } else { index += 1; }
        }
        if retire_object(row).is_err() { cursor += 1; }
    }
    let left = (&*core::ptr::addr_of!(OBJECTS)).iter().any(|row| row.has_cleanup());
    CLEANUP.store(left, Ordering::Release);
}
