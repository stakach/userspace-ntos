//! Native ownership for helper, display, and keyboard system images.

use super::*;
use nt_pe_loader::load_failure::LoadFailure;
use nt_pe_loader::module_namespace::{self, DependencyStack, ImageExports, Symbol};
use nt_pe_loader::system_module::{SystemImageIdentity, SystemModule, SystemModuleHandleIdentity};

fn root_pool_load_failure(error: crate::win32k_subsystem::RootPoolError) -> LoadFailure {
    use crate::win32k_subsystem::RootPoolError;
    match error {
        RootPoolError::BusyNoEffect => LoadFailure::BusyNoEffect,
        RootPoolError::InsufficientResources => LoadFailure::InsufficientResources,
        RootPoolError::InvalidIdentity | RootPoolError::Indeterminate => LoadFailure::NativeFailure,
    }
}

struct NativeBacking {
    handle: crate::win32k_subsystem::RootProviderPoolAllocation,
    vspace_cap: u64,
    frame_base: u64,
    frame_count: u64,
    frames_created: u64,
    exec_mapped: u64,
    host_mapped: u64,
    exec_maps: Vec<u64>,
    host_maps: Vec<u64>,
    rights: Vec<u64>,
    exec_pt: Option<(u64, bool)>,
    host_pt: Option<(u64, bool)>,
    provider: nt_provider_wait::ProviderDomainIdentity,
    pml4: u64,
    base: u64,
    exception_image: Option<(u64, u32)>,
    pool_retire_busy: bool,
    exports: ImageExports,
}

static mut LOADED: Vec<SystemModule<NativeBacking>> = Vec::new();
static mut QUARANTINED: Vec<Option<NativeBacking>> = Vec::new();
static mut DEPENDENCIES: Option<DependencyStack> = None;
const DEMAND_BASE: u64 = 0x0000_0100_08b0_0000;
const DEMAND_LIMIT: u64 = win32k_subsystem::WIN32K_FB_VA;
static mut DEMAND_NEXT: u64 = DEMAND_BASE;
struct DemandReservation {
    name: alloc::string::String,
    path: Vec<u8>,
    bytes: Vec<u8>,
    provider: nt_provider_wait::ProviderDomainIdentity,
    image_owner: u64,
    pml4: u64,
    base: u64,
    frames: u64,
}
static mut DEMAND_RESERVATIONS: Vec<DemandReservation> = Vec::new();

pub(crate) unsafe fn abandon_pending_reservation(name: &str, pml4: u64) {
    let Some(provider) = crate::current_win32k_provider_domain() else { return; };
    let image_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
    let rows = &mut *core::ptr::addr_of_mut!(DEMAND_RESERVATIONS);
    if let Some(index) = rows.iter().position(|row|
        row.name == name && row.pml4 == pml4 && row.provider == provider
            && row.image_owner == image_owner)
    {
        rows.remove(index);
    }
}
const _: () = assert!(WIN32K_STATIC_IMPORT_BASE_VA < WIN32K_STATIC_IMPORT_LIMIT_VA);
const _: () = assert!(WIN32K_STATIC_IMPORT_LIMIT_VA <= DEMAND_BASE);
const _: () = assert!(DEMAND_BASE < DEMAND_LIMIT);

struct DependencyGuard(alloc::string::String);
impl Drop for DependencyGuard {
    fn drop(&mut self) {
        unsafe {
            if (&mut *core::ptr::addr_of_mut!(DEPENDENCIES))
                .as_mut()
                .unwrap()
                .leave(&self.0)
                .is_err()
            {
                crate::provider_bugcheck::report(0xc4, [0, 0, 0, 111]);
            }
        }
    }
}

unsafe fn enter_dependency(name: &str) -> Option<DependencyGuard> {
    let slot = &mut *core::ptr::addr_of_mut!(DEPENDENCIES);
    if slot.is_none() {
        *slot = Some(DependencyStack::default());
    }
    slot.as_mut()?.enter(name).ok()?;
    Some(DependencyGuard(module_namespace::module_leaf(name).ok()?))
}

unsafe fn loaded_name(name: &str, pml4: u64) -> Option<(u64, u32)> {
    let provider = crate::current_win32k_provider_domain()?;
    (&*core::ptr::addr_of!(LOADED))
        .iter()
        .find(|module| {
            module.backing().exports.name == name
                && module.backing().pml4 == pml4
                && module.backing().provider == provider
                && module.image().image_owner == WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
        })
        .map(|module| (module.image().base, module.image().size))
}

pub(crate) unsafe fn loaded_image(name: &str, pml4: u64) -> bool {
    let Ok(name) = module_namespace::module_leaf(name) else { return false; };
    loaded_name(&name, pml4).is_some()
}

pub(crate) unsafe fn loaded_exports(name: &str, pml4: u64) -> Option<ImageExports> {
    let name = module_namespace::module_leaf(name).ok()?;
    let provider = crate::current_win32k_provider_domain()?;
    (&*core::ptr::addr_of!(LOADED)).iter().find(|module| {
        module.backing().exports.name == name
            && module.backing().pml4 == pml4
            && module.backing().provider == provider
            && module.image().image_owner == WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
    }).map(|module| module.backing().exports.clone())
}

/// Exact byte snapshots acquired before mapping. The routed GDI owner retains these until the
/// whole dependency closure is mapped; a name alone never authorizes a fresh disk read.
pub(crate) struct ImageSnapshot {
    pub name: alloc::string::String,
    pub path: Vec<u8>,
    pub bytes: Vec<u8>,
}

fn snapshot_for<'a>(catalog: &'a [ImageSnapshot], name: &str) -> Option<&'a ImageSnapshot> {
    catalog.iter().find(|snapshot| snapshot.name == name)
}

/// Admit mutable static storage in an exact live helper image loaded for this provider.
/// Provider pointer values are used only to locate the image; its retained mapping and
/// per-page rights remain the storage authority.
pub(crate) unsafe fn contains_loaded_writable_storage(body: u64, length: u64) -> bool {
    let Some(provider) = crate::current_win32k_provider_domain() else { return false; };
    let Some(end) = body.checked_add(length) else { return false; };
    if length == 0 { return false; }
    (&*core::ptr::addr_of!(LOADED)).iter().any(|module| {
        let backing = module.backing();
        let image = module.image();
        if backing.provider != provider
            || image.image_owner != WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
            || body < image.base
            || end > image.base + u64::from(image.size)
        { return false; }
        let first = ((body - image.base) / 0x1000) as usize;
        let last = ((end - 1 - image.base) / 0x1000) as usize;
        backing.rights.get(first..=last).is_some_and(|rights| rights.iter().all(|right| *right == RW_NX))
    })
}

/// File discovery is shared FS policy, not a driver-name dispatch table.
///
/// This is the Boot inline route's synchronous reader. Once the native block handoff starts the
/// registered mounted-volume Device owns installed names; a caller on that route acquires the
/// bytes through retained CREATE/READ IRPs and maps them with `load_installed_from_catalog`.
pub(crate) unsafe fn load_installed(name: &str, pml4: u64) -> Result<(u64, u32), LoadFailure> {
    let name = module_namespace::module_leaf(name).map_err(|_| LoadFailure::InvalidImage)?;
    if let Some(image) = loaded_name(&name, pml4) {
        abandon_pending_reservation(&name, pml4);
        return Ok(image);
    }
    if module_namespace::core_role(&name).is_some() {
        return Err(LoadFailure::InvalidImage);
    }
    let route = crate::fs_loader::exec_fs_mount_identity()
        .and_then(crate::fs_loader::exec_block_route_kind);
    if nt_fs::installed_image_reader(route) != Some(nt_fs::InstalledImageReader::BootReader) {
        return Err(LoadFailure::DeviceNotReady);
    }
    let fs = exec_fs().ok_or(LoadFailure::NativeFailure)?;
    let mut path = crate::installed_layout::SYSTEM32_PREFIX.to_vec();
    path.extend_from_slice(name.as_bytes());
    let location = fat_open_path(&fs, &path)
        .or_else(|| {
            let mut driver_path = crate::installed_layout::DRIVERS_PREFIX.to_vec();
            driver_path.extend_from_slice(name.as_bytes());
            fat_open_path(&fs, &driver_path)
        })
        .ok_or(LoadFailure::FileMissing)?;
    if location.1 == 0 {
        return Err(LoadFailure::InvalidImage);
    }
    let source =
        crate::fs_loader::pool_alloc(location.1).ok_or(LoadFailure::InsufficientResources)?;
    if fat_read_file(&fs, location.0, location.1, source) != location.1 {
        return Err(LoadFailure::NativeFailure);
    }
    load_snapshot(&name, &path, pml4, source, location.1, None)
}

/// Map only bytes retained by the routed owner; recursive imports and forwarders consult the
/// same catalog. No path lookup or physical read is allowed from this entry point.
pub(crate) unsafe fn load_installed_from_catalog(
    name: &str, pml4: u64, catalog: &[ImageSnapshot],
) -> Result<(u64, u32), LoadFailure> {
    let name = module_namespace::module_leaf(name).map_err(|_| LoadFailure::InvalidImage)?;
    if let Some(image) = loaded_name(&name, pml4) {
        abandon_pending_reservation(&name, pml4);
        return Ok(image);
    }
    if module_namespace::core_role(&name).is_some() { return Err(LoadFailure::InvalidImage); }
    let snapshot = snapshot_for(catalog, &name).ok_or(LoadFailure::FileMissing)?;
    let length = u32::try_from(snapshot.bytes.len()).map_err(|_| LoadFailure::InvalidImage)?;
    load_snapshot(&name, &snapshot.path, pml4, snapshot.bytes.as_ptr() as u64, length, Some(catalog))
}

unsafe fn load_snapshot(
    name: &str, path: &[u8], pml4: u64, source: u64, length: u32,
    catalog: Option<&[ImageSnapshot]>,
) -> Result<(u64, u32), LoadFailure> {
    let bytes = core::slice::from_raw_parts(source as *const u8, length as usize);
    let pe = nt_pe_loader::PeFile::parse(bytes).map_err(|_| LoadFailure::InvalidImage)?;
    let frames = (u64::from(pe.size_of_image()) + 0xfff) / 0x1000;
    let provider = crate::current_win32k_provider_domain().ok_or(LoadFailure::NativeFailure)?;
    let image_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
    let prior_base = (&*core::ptr::addr_of!(DEMAND_RESERVATIONS)).iter()
        .find(|row| row.name == name && row.pml4 == pml4 && row.provider == provider
            && row.image_owner == image_owner)
        .map(|row| {
            if row.frames == frames && row.path == path && row.bytes == bytes {
                Some(row.base)
            } else {
                None
            }
        });
    let base = match prior_base {
        Some(None) => return Err(LoadFailure::InvalidImage),
        Some(Some(base)) => base,
        None => DEMAND_NEXT,
    };
    let end = base
        .checked_add(
            frames
                .checked_mul(0x1000)
                .ok_or(LoadFailure::InsufficientResources)?,
        )
        .ok_or(LoadFailure::InsufficientResources)?;
    if end > DEMAND_LIMIT {
        return Err(LoadFailure::InsufficientResources);
    }
    if prior_base.is_none() {
        let next = end.checked_add(0xfff).ok_or(LoadFailure::InsufficientResources)? & !0xfff;
        let mut retained_path = Vec::new();
        retained_path.try_reserve_exact(path.len()).map_err(|_| LoadFailure::InsufficientResources)?;
        retained_path.extend_from_slice(path);
        let mut retained_bytes = Vec::new();
        retained_bytes.try_reserve_exact(bytes.len()).map_err(|_| LoadFailure::InsufficientResources)?;
        retained_bytes.extend_from_slice(bytes);
        let mut retained_name = alloc::string::String::new();
        retained_name.try_reserve_exact(name.len()).map_err(|_| LoadFailure::InsufficientResources)?;
        retained_name.push_str(name);
        let reservations = &mut *core::ptr::addr_of_mut!(DEMAND_RESERVATIONS);
        reservations.try_reserve(1).map_err(|_| LoadFailure::InsufficientResources)?;
        reservations.push(DemandReservation {
            name: retained_name, path: retained_path, bytes: retained_bytes,
            provider, image_owner, pml4, base, frames,
        });
        // The reservation precedes recursive dependency loading and every native effect.
        DEMAND_NEXT = next;
    }
    let result = load_one_driver_result_with_catalog(
        source, length, name, base, frames, pml4, catalog,
    );
    if matches!(result, Err(LoadFailure::BusyNoEffect)) {
        return Err(LoadFailure::BusyNoEffect);
    }
    let reservations = &mut *core::ptr::addr_of_mut!(DEMAND_RESERVATIONS);
    if let Some(index) = reservations.iter().position(|row|
        row.name == name && row.pml4 == pml4 && row.provider == provider
            && row.image_owner == image_owner) {
        reservations.remove(index);
    }
    let result = result?;
    let _ = register_system_module(&path, base, result.2);
    Ok((base, result.2))
}

unsafe fn checked_image(
    src: u64,
    length: u32,
    name: &str,
    base: u64,
    frames: u64,
    pml4: u64,
    catalog: Option<&[ImageSnapshot]>,
) -> Result<(nt_pe_loader::MappedImage, ImageExports, Vec<u64>, u32), LoadFailure> {
    let bytes = core::slice::from_raw_parts(src as *const u8, length as usize);
    let pe = nt_pe_loader::PeFile::parse(bytes).map_err(|_| LoadFailure::InvalidImage)?;
    if u64::from(pe.size_of_image())
        > frames
            .checked_mul(0x1000)
            .ok_or(LoadFailure::InvalidImage)?
    {
        return Err(LoadFailure::InvalidImage);
    }
    let mut mapped = pe.map(base).map_err(|_| LoadFailure::InvalidImage)?;
    let imports = pe.imports().map_err(|_| LoadFailure::InvalidImage)?;
    for dll in &imports {
        let name =
            module_namespace::module_leaf(&dll.name).map_err(|_| LoadFailure::InvalidImage)?;
        if module_namespace::core_role(&name).is_none() && name != "win32k.sys" {
            load_dependency(&name, pml4, catalog)?;
        }
    }
    for dll in imports {
        for function in dll.functions {
            let symbol = match &function {
                nt_pe_loader::ImportRef::ByName { name, .. } => Symbol::Name(name.clone()),
                nt_pe_loader::ImportRef::ByOrdinal { ordinal, .. } => Symbol::Ordinal(*ordinal),
            };
            let address = resolve_import(&dll.name, symbol, pml4, catalog, &mut Vec::new())?;
            mapped
                .patch_iat(function.iat_slot_rva(), address)
                .map_err(|_| LoadFailure::InvalidImage)?;
        }
    }
    if let Some(rva) = pe.security_cookie_rva() {
        mapped
            .bytes
            .get_mut(
                rva as usize
                    ..(rva as usize)
                        .checked_add(8)
                        .ok_or(LoadFailure::InvalidImage)?,
            )
            .ok_or(LoadFailure::InvalidImage)?
            .copy_from_slice(&nt_pe_loader::SECURITY_COOKIE_SEED.to_le_bytes());
    }
    let exports = ImageExports::from_mapped(name, base, &mapped.bytes)
        .map_err(|_| LoadFailure::InvalidImage)?;
    let mut rights = frame_records(
        usize::try_from(frames).map_err(|_| LoadFailure::InsufficientResources)?,
        RO_NX,
    )
    .ok_or(LoadFailure::InsufficientResources)?;
    for (index, rights) in rights.iter_mut().enumerate() {
        *rights = match pe.protection_at(
            u32::try_from(index.checked_mul(0x1000).ok_or(LoadFailure::InvalidImage)?)
                .map_err(|_| LoadFailure::InvalidImage)?,
        ) {
            nt_pe_loader::Protection::ReadOnly => RO_NX,
            nt_pe_loader::Protection::ReadWrite => RW_NX,
            nt_pe_loader::Protection::ReadExecute => 2,
        };
    }
    let export_rva = pe
        .headers()
        .data_directory(nt_pe_loader::DIRECTORY_ENTRY_EXPORT)
        .virtual_address;
    Ok((mapped, exports, rights, export_rva))
}

unsafe fn resolve_import(
    module: &str,
    symbol: Symbol,
    pml4: u64,
    catalog: Option<&[ImageSnapshot]>,
    seen: &mut Vec<(alloc::string::String, Symbol)>,
) -> Result<u64, LoadFailure> {
    let module = module_namespace::module_leaf(module).map_err(|_| LoadFailure::InvalidImage)?;
    if seen.len() >= 64 || seen.iter().any(|pair| pair.0 == module && pair.1 == symbol) {
        return Err(LoadFailure::InvalidImage);
    }
    seen.push((module.clone(), symbol.clone()));
    if let Some(role) = module_namespace::core_role(&module) {
        let Symbol::Name(name) = symbol else {
            return Err(LoadFailure::MissingExport);
        };
        let module = match role {
            module_namespace::CoreRole::Kernel => "ntoskrnl.exe",
            module_namespace::CoreRole::Hal => "hal.dll",
        };
        let address = win32k_subsystem::export_addr_for_module(module, &name);
        return (address != 0)
            .then_some(address)
            .ok_or(LoadFailure::MissingExport);
    }
    let image = if module == "win32k.sys" {
        crate::win32k_seh_image::win32k_exports(pml4).ok_or(LoadFailure::NativeFailure)?
    } else {
        load_dependency(&module, pml4, catalog)?;
        let provider = crate::current_win32k_provider_domain().ok_or(LoadFailure::NativeFailure)?;
        (&*core::ptr::addr_of!(LOADED))
            .iter()
            .find(|record| {
                record.backing().exports.name == module
                    && record.backing().provider == provider
                    && record.backing().pml4 == pml4
                    && record.image().image_owner == WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
            })
            .ok_or(LoadFailure::NativeFailure)?
            .backing()
            .exports
            .clone()
    };
    let export = image
        .exports
        .iter()
        .find(|export| match &symbol {
            Symbol::Name(name) => export.name == *name,
            Symbol::Ordinal(ordinal) => export.ordinal == *ordinal,
        })
        .ok_or(LoadFailure::MissingExport)?;
    match &export.target {
        module_namespace::ExportTarget::Rva(rva) => {
            if *rva == 0 || *rva >= image.size {
                return Err(LoadFailure::InvalidImage);
            }
            image
                .base
                .checked_add(u64::from(*rva))
                .ok_or(LoadFailure::InvalidImage)
        }
        module_namespace::ExportTarget::Forwarder(target) => {
            let (module, name) = target.rsplit_once('.').ok_or(LoadFailure::InvalidImage)?;
            let module = module_namespace::forwarder_module(module)
                .map_err(|_| LoadFailure::InvalidImage)?;
            let symbol = if let Some(ordinal) = name.strip_prefix('#') {
                Symbol::Ordinal(ordinal.parse().map_err(|_| LoadFailure::InvalidImage)?)
            } else {
                Symbol::Name(alloc::string::String::from(name))
            };
            resolve_import(&module, symbol, pml4, catalog, seen)
        }
    }
}

unsafe fn load_dependency(
    name: &str, pml4: u64, catalog: Option<&[ImageSnapshot]>,
) -> Result<(u64, u32), LoadFailure> {
    match catalog {
        Some(catalog) => load_installed_from_catalog(name, pml4, catalog),
        None => load_installed(name, pml4),
    }
}

struct Loading {
    backing: Option<NativeBacking>,
    quarantine: usize,
}

impl Drop for Loading {
    fn drop(&mut self) {
        if let Some(mut backing) = self.backing.take() {
            unsafe {
                if rollback_known(&mut backing) {
                    return;
                }
                // Published exception readers or failed exact rollback forbid resource reuse.
                (&mut *core::ptr::addr_of_mut!(QUARANTINED))[self.quarantine] = Some(backing);
            }
        }
    }
}

/// Native teardown failure may have an uncertain effect, so only the final pool retirement
/// can be retried. A registered exception image remains quarantined for its readers.
pub(crate) unsafe fn redrive_quarantined() {
    let _durable = crate::allocator::enter_durable();
    let provider = crate::current_win32k_provider_domain();
    let image_owner = WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire);
    (&mut *core::ptr::addr_of_mut!(DEMAND_RESERVATIONS)).retain(|row|
        Some(row.provider) == provider && row.image_owner == image_owner);
    for slot in &mut *core::ptr::addr_of_mut!(QUARANTINED) {
        if let Some(backing) = slot.as_mut() {
            if backing.pool_retire_busy && native_rollback_finished(backing) {
                match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(backing.handle) {
                    Ok(()) => *slot = None,
                    Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {},
                    Err(_) => backing.pool_retire_busy = false,
                }
            }
        }
    }
}

fn native_rollback_finished(backing: &NativeBacking) -> bool {
    backing.exception_image.is_none()
        && backing.vspace_cap == 0
        && backing.frame_count == 0
        && backing.frames_created == 0
        && backing.exec_mapped == 0
        && backing.host_mapped == 0
        && backing.exec_maps.iter().all(|cap| *cap == 0)
        && backing.host_maps.iter().all(|cap| *cap == 0)
}

unsafe fn rollback_known(backing: &mut NativeBacking) -> bool {
    if backing.exception_image.is_some() {
        return false;
    }
    for (maps, mapped) in [
        (&mut backing.host_maps, &mut backing.host_mapped),
        (&mut backing.exec_maps, &mut backing.exec_mapped),
    ] {
        for index in (0..maps.len()).rev() {
            let cap = maps[index];
            if cap == 0 {
                continue;
            }
            if (index as u64) < *mapped {
                if page_unmap_r(cap) != 0 {
                    return false;
                }
                *mapped -= 1;
            }
            if cnode_delete_recycle_r(cap) != 0 {
                return false;
            }
            maps[index] = 0;
        }
    }
    if backing.frame_base != 0 {
        for index in backing.frames_created..backing.frame_count {
            recycle_deleted_root_slot(backing.frame_base + index);
        }
        backing.frame_count = backing.frames_created;
        while backing.frames_created != 0 {
            let cap = backing.frame_base + backing.frames_created - 1;
            if cnode_delete_recycle_r(cap) != 0 {
                return false;
            }
            backing.frames_created -= 1;
            backing.frame_count -= 1;
        }
    } else {
        // No slot run was reserved; clear the planned count before retrying only pool retirement.
        backing.frame_count = 0;
    }
    // Page-table objects belong to DRIVER_LOAD_PAGE_TABLES, including reusable empty tables.
    if backing.vspace_cap != 0 {
        if cnode_delete_recycle_r(backing.vspace_cap) != 0 {
            return false;
        }
        backing.vspace_cap = 0;
    }
    match crate::win32k_subsystem::try_retire_root_provider_pool_allocation(backing.handle) {
        Ok(()) => true,
        Err(crate::win32k_subsystem::RootPoolError::BusyNoEffect) => {
            backing.pool_retire_busy = true;
            false
        }
        Err(_) => false,
    }
}

fn image_identity(backing: &NativeBacking, res: (u32, u32, u32)) -> SystemImageIdentity {
    SystemImageIdentity {
        provider_domain: backing.provider.domain,
        provider_generation: backing.provider.generation,
        vspace: backing.pml4,
        image_owner: WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire),
        base: backing.base,
        size: res.2,
        entry_rva: res.0,
        export_rva: res.1,
    }
}

fn handle_identity(
    lease: crate::win32k_subsystem::ProviderPoolPacketLease,
) -> SystemModuleHandleIdentity {
    let native = lease.native_identity();
    SystemModuleHandleIdentity {
        address: lease.address(),
        allocation_id: native.allocation_id,
        allocation_generation: native.allocation_generation,
    }
}

pub(crate) unsafe fn module_handle(base: u64, size: u32) -> Option<u64> {
    let provider = crate::current_win32k_provider_domain()?;
    (&*core::ptr::addr_of!(LOADED))
        .iter()
        .find(|module| {
            let image = module.image();
            image.base == base
                && image.size == size
                && image.provider_domain == provider.domain
                && image.provider_generation == provider.generation
                && image.image_owner == WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
        })
        .map(|module| module.handle().address)
}

pub(crate) unsafe fn acquire_load(handle: u64) -> Result<(), i32> {
    let provider = crate::current_win32k_provider_domain().ok_or(0xc000_0008u32 as i32)?;
    let Some(module) = (&mut *core::ptr::addr_of_mut!(LOADED))
        .iter_mut()
        .find(|module| module.handle().address == handle)
    else {
        return Err(0xc000_0008u32 as i32);
    };
    let image = module.image();
    if image.provider_domain != provider.domain
        || image.provider_generation != provider.generation
        || image.image_owner != WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
    {
        return Err(0xc000_0008u32 as i32);
    }
    module
        .retain_load(image, handle_identity(module.backing().handle.packet_lease()))
        .map(|_| ())
        .map_err(|_| 0xc000_009au32 as i32)
}

#[cfg(feature = "source-irp-integration")]
pub(super) unsafe fn probe_export(handle: u64, name: &str, length: u64, executable: bool) -> Option<u64> {
    let provider = crate::current_win32k_provider_domain()?;
    let module = (&*core::ptr::addr_of!(LOADED)).iter().find(|module| {
        module.handle().address == handle && module.backing().provider == provider
            && module.image().image_owner == WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
            && module.load_references() != 0
    })?;
    let export = module.backing().exports.exports.iter().find(|export| export.name == name)?;
    let nt_pe_loader::module_namespace::ExportTarget::Rva(rva) = &export.target else { return None; };
    let end = u64::from(*rva).checked_add(length)?;
    if length == 0 || end > u64::from(module.image().size) {
        return None;
    }
    let rights = module.backing().rights.get(*rva as usize / 0x1000..=((end - 1) / 0x1000) as usize)?;
    if executable && rights.iter().any(|rights| *rights != 2) { return None; }
    module.image().base.checked_add(u64::from(*rva))
}

pub(crate) unsafe fn unload(handle: u64) -> i32 {
    let Some(module) = (&mut *core::ptr::addr_of_mut!(LOADED))
        .iter_mut()
        .find(|module| module.handle().address == handle)
    else {
        return 0xc000_0008u32 as i32;
    };
    let image = module.image();
    let provider = nt_provider_wait::ProviderDomainIdentity {
        domain: image.provider_domain,
        generation: image.provider_generation,
    };
    if !crate::win32k_provider_domain_is_current(provider)
    {
        return 0xc000_0008u32 as i32;
    }
    match module.request_unload(handle_identity(module.backing().handle.packet_lease())) {
        Err(nt_pe_loader::system_module::SystemModuleError::TeardownUnsupported) => {
            0xc000_00bbu32 as i32
        }
        _ => 0xc000_0008u32 as i32,
    }
}

pub(crate) unsafe fn service_request(pointer: u64, length: u64,
    source: crate::spawn_hosts::shared_ingress::owner::runtime::PhysicalSource) -> (i32, u64) {
    use nt_pe_loader::system_image_request::{self, Request};
    let rejected = |stage: &[u8], status: i32| {
        print_str(b"[gdi-image-root] rejected stage="); print_str(stage);
        print_str(b" status=0x"); print_hex(status as u32);
        print_str(b" packet=0x"); print_hex_u64(pointer);
        print_str(b" length="); print_u64(length); print_str(b"\n");
        (status, 0)
    };
    if length != system_image_request::PACKET_BYTES as u64 {
        return rejected(b"packet-length", 0xc000_000du32 as i32);
    }
    let _durable = crate::allocator::enter_durable();
    let Ok((lease, bytes)) =
        win32k_subsystem::capture_provider_pool_packet(pointer, length as usize)
    else {
        return rejected(b"packet-capture", 0xc000_000du32 as i32);
    };
    let Some(request) = system_image_request::decode(&bytes) else {
        return rejected(b"packet-decode", 0xc000_000du32 as i32);
    };
    if !win32k_subsystem::provider_pool_packet_lease_live(lease) {
        return rejected(b"packet-live", 0xc000_000du32 as i32);
    }
    match request {
        Request::Unload(handle) => (unload(handle), 0),
        Request::Load(name) => {
            let pml4 = source.pml4;
            if pml4 == 0 {
                return rejected(b"caller-vspace", 0xc000_00a3u32 as i32);
            }
            let (base, size) = match load_installed(&name, pml4) {
                Ok(image) => image,
                Err(error) => return rejected(b"load-installed", error.ntstatus()),
            };
            match publish_loaded_image(&name, base, size) {
                Ok(handle) => (0, handle),
                Err(PublishImageError::Status(status)) => rejected(b"image-publication", status),
                Err(PublishImageError::BusyNoEffect) => rejected(
                    b"image-publication-busy", LoadFailure::BusyNoEffect.ntstatus(),
                ),
            }
        }
    }
}

pub(crate) unsafe fn load_catalog_and_publish(
    name: &str, pml4: u64, catalog: &[ImageSnapshot],
) -> Result<(i32, u64), ()> {
    let (base, size) = match load_installed_from_catalog(name, pml4, catalog) {
        Ok(image) => image,
        Err(LoadFailure::BusyNoEffect) => return Err(()),
        Err(error) => return Ok((error.ntstatus(), 0)),
    };
    match publish_loaded_image(name, base, size) {
        Ok(handle) => Ok((0, handle)),
        Err(PublishImageError::BusyNoEffect) => Err(()),
        Err(PublishImageError::Status(status)) => Ok((status, 0)),
    }
}

enum PublishImageError { BusyNoEffect, Status(i32) }

unsafe fn publish_loaded_image(name: &str, base: u64, size: u32) -> Result<u64, PublishImageError> {
    let handle = module_handle(base, size).ok_or(PublishImageError::Status(0xc000_0008u32 as i32))?;
    let module = (&*core::ptr::addr_of!(LOADED))
        .iter()
        .find(|record| record.handle().address == handle)
        .ok_or(PublishImageError::Status(0xc000_0008u32 as i32))?;
    let image = module.image();
    let registered = win32k_subsystem::register_gdi_driver_image(
        name.as_bytes(),
        base,
        base + u64::from(image.entry_rva),
        if image.export_rva == 0 { 0 } else { base + u64::from(image.export_rva) },
        size,
    ).map_err(|error| match error {
        win32k_subsystem::RootPoolError::BusyNoEffect => PublishImageError::BusyNoEffect,
        win32k_subsystem::RootPoolError::InsufficientResources =>
            PublishImageError::Status(0xc000_009au32 as i32),
        _ => PublishImageError::Status(0xc000_0001u32 as i32),
    })?;
    if !registered {
        return Err(PublishImageError::Status(0xc000_009au32 as i32));
    }
    acquire_load(handle).map_err(PublishImageError::Status)?;
    Ok(handle)
}

#[inline(never)]
unsafe fn load_one_driver_fail<T>(
    stage: &[u8],
    subject: u64,
    error: u64,
) -> Result<T, LoadFailure> {
    print_str(b"[win32k-svc] driver image load ");
    print_str(stage);
    print_str(b" failed subject=0x");
    print_hex((subject >> 32) as u32);
    print_hex(subject as u32);
    print_str(b" error=");
    print_u64(error);
    print_str(b"\n");
    Err(LoadFailure::from_native_error(error))
}

#[derive(Clone, Copy)]
struct DriverLoadPageTable {
    pml4: u64,
    base: u64,
    cap: u64,
    mapped: bool,
    provider: Option<nt_provider_wait::ProviderDomainIdentity>,
    image_owner: u64,
}

const DRIVER_LOAD_PT_SPAN: u64 = 0x20_0000;
static mut DRIVER_LOAD_PAGE_TABLES: Option<Vec<DriverLoadPageTable>> = None;

#[inline]
fn driver_load_pt_base(va: u64) -> u64 {
    va & !(DRIVER_LOAD_PT_SPAN - 1)
}

unsafe fn driver_load_page_tables_mut() -> &'static mut Vec<DriverLoadPageTable> {
    let slot = &mut *core::ptr::addr_of_mut!(DRIVER_LOAD_PAGE_TABLES);
    if slot.is_none() {
        *slot = Some(Vec::new());
    }
    slot.as_mut().unwrap()
}

unsafe fn driver_load_page_table_find(pml4: u64, base: u64) -> Option<u64> {
    let provider = if pml4 == CAP_INIT_THREAD_VSPACE {
        None
    } else {
        crate::current_win32k_provider_domain()
    };
    let owner = if provider.is_some() {
        WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
    } else {
        0
    };
    (&*core::ptr::addr_of!(DRIVER_LOAD_PAGE_TABLES))
        .as_ref()
        .and_then(|records| {
            records
                .iter()
                .find(|record| {
                    record.pml4 == pml4
                        && record.base == base
                        && record.mapped
                        && record.provider == provider
                        && record.image_owner == owner
                })
                .map(|record| record.cap)
        })
}

unsafe fn driver_load_page_table_insert(pml4: u64, base: u64, cap: u64) -> bool {
    let records = driver_load_page_tables_mut();
    if records.try_reserve(1).is_err() {
        print_str(b"[driver-load] page-table record allocation failed pml4=0x");
        print_hex((pml4 >> 32) as u32);
        print_hex(pml4 as u32);
        print_str(b" base=0x");
        print_hex((base >> 32) as u32);
        print_hex(base as u32);
        print_str(b"\n");
        return false;
    }
    let provider = if pml4 == CAP_INIT_THREAD_VSPACE {
        None
    } else {
        crate::current_win32k_provider_domain()
    };
    if pml4 != CAP_INIT_THREAD_VSPACE && provider.is_none() {
        return false;
    }
    let image_owner = if provider.is_some() {
        WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire)
    } else {
        0
    };
    records.push(DriverLoadPageTable {
        pml4,
        base,
        cap,
        mapped: false,
        provider,
        image_owner,
    });
    true
}

unsafe fn ensure_driver_load_page_table(
    pml4: u64,
    va: u64,
    stage_prefix: &[u8],
    map_pml4: u64,
) -> Result<(u64, bool), LoadFailure> {
    let base = driver_load_pt_base(va);
    if let Some(existing) = driver_load_page_table_find(pml4, base) {
        return Ok((existing, false));
    }
    driver_load_page_tables_mut()
        .try_reserve(1)
        .map_err(|_| LoadFailure::InsufficientResources)?;
    let Some(pt) = try_alloc_slot() else {
        return Err(LoadFailure::InsufficientResources);
    };
    let error = untyped_retype_r(CAP_INIT_UNTYPED, OBJ_X86_PAGE_TABLE, PAGING_BITS, 1, pt);
    if error != 0 {
        recycle_deleted_root_slot(pt);
        return load_one_driver_fail(stage_prefix, pt, error);
    }
    if !driver_load_page_table_insert(pml4, base, pt) {
        crate::provider_bugcheck::report(0xc4, [pml4, base, pt, 110]);
    }
    let error = paging_struct_map_r(pt, LBL_X86_PAGE_TABLE_MAP, base, map_pml4);
    if error != 0 {
        return load_one_driver_fail(stage_prefix, base, error);
    }
    driver_load_page_tables_mut()
        .iter_mut()
        .find(|row| row.cap == pt && row.pml4 == pml4 && row.base == base)
        .expect("retained driver page table")
        .mapped = true;
    Ok((pt, true))
}

fn frame_records(count: usize, value: u64) -> Option<Vec<u64>> {
    let mut records = Vec::new();
    records.try_reserve_exact(count).ok()?;
    records.resize(count, value);
    Some(records)
}

pub(super) unsafe fn load_one_driver_result(
    src_va: u64,
    source_len: u32,
    name: &str,
    dst_va: u64,
    frames: u64,
    host_pml4: u64,
) -> Result<(u32, u32, u32), LoadFailure> {
    load_one_driver_result_with_catalog(
        src_va, source_len, name, dst_va, frames, host_pml4, None,
    )
}

unsafe fn load_one_driver_result_with_catalog(
    src_va: u64,
    source_len: u32,
    name: &str,
    dst_va: u64,
    frames: u64,
    host_pml4: u64,
    catalog: Option<&[ImageSnapshot]>,
) -> Result<(u32, u32, u32), LoadFailure> {
    let _durable = crate::allocator::enter_durable();
    let _dependency = enter_dependency(name).ok_or(LoadFailure::InvalidImage)?;
    let provider = crate::current_win32k_provider_domain().ok_or(LoadFailure::NativeFailure)?;
    let count = usize::try_from(frames).map_err(|_| LoadFailure::InsufficientResources)?;
    if count == 0
        || dst_va == 0
        || dst_va & 0xfff != 0
        || host_pml4 == 0
        || dst_va
            .checked_add(
                frames
                    .checked_mul(0x1000)
                    .ok_or(LoadFailure::InsufficientResources)?,
            )
            .is_none()
        || WIN32K_ROOT_IMAGE_MAP_OWNER.load(Ordering::Acquire) == 0
        || (&*core::ptr::addr_of!(LOADED))
            .iter()
            .any(|module| module.image().base == dst_va)
        || (&*core::ptr::addr_of!(QUARANTINED))
            .iter()
            .flatten()
            .any(|backing| {
                let end = backing
                    .base
                    .saturating_add(backing.frame_count.saturating_mul(0x1000));
                dst_va < end && backing.base < dst_va.saturating_add(frames.saturating_mul(0x1000))
            })
    {
        return Err(LoadFailure::NativeFailure);
    }
    let (mapped, exports, rights, export_rva) =
        checked_image(src_va, source_len, name, dst_va, frames, host_pml4, catalog)?;
    let res = (
        mapped.entry_rva,
        export_rva,
        u32::try_from(mapped.bytes.len()).map_err(|_| LoadFailure::InsufficientResources)?,
    );
    let exec_maps = frame_records(count, 0).ok_or(LoadFailure::InsufficientResources)?;
    let host_maps = frame_records(count, 0).ok_or(LoadFailure::InsufficientResources)?;
    (&mut *core::ptr::addr_of_mut!(LOADED))
        .try_reserve(1)
        .map_err(|_| LoadFailure::InsufficientResources)?;
    let failures = &mut *core::ptr::addr_of_mut!(QUARANTINED);
    failures
        .try_reserve(1)
        .map_err(|_| LoadFailure::InsufficientResources)?;
    let index = failures.len();
    let handle = crate::win32k_subsystem::try_allocate_root_provider_pool_allocation_with(
        64,
        |packet| {
            let mut bytes = [0u8; 64];
            for (chunk, value) in bytes.chunks_exact_mut(8).zip([
                0x4744_494d_4f44_554c,
                packet.native_identity().allocation_generation,
                provider.domain,
                provider.generation,
                host_pml4,
                dst_va,
                u64::from(res.2),
                0,
            ]) {
                chunk.copy_from_slice(&value.to_le_bytes());
            }
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), packet.address() as *mut u8, bytes.len());
        },
    ).map_err(root_pool_load_failure)?;
    failures.push(None);
    let mut loading = Loading {
        quarantine: index,
        backing: Some(NativeBacking {
            handle,
            vspace_cap: 0,
            frame_base: 0,
            frame_count: frames,
            frames_created: 0,
            exec_mapped: 0,
            host_mapped: 0,
            exec_maps,
            host_maps,
            rights,
            exec_pt: None,
            host_pt: None,
            provider,
            pml4: host_pml4,
            base: dst_va,
            exception_image: None,
            pool_retire_busy: false,
            exports,
        }),
    };
    let backing = loading.backing.as_mut().unwrap();
    let (vspace_cap, error) = copy_cap_r(host_pml4);
    if error != 0 {
        return load_one_driver_fail(b"vspace-retain", host_pml4, error);
    }
    backing.vspace_cap = vspace_cap;
    backing.exec_pt = Some(ensure_driver_load_page_table(
        CAP_INIT_THREAD_VSPACE,
        dst_va,
        b"exec-pt-map",
        CAP_INIT_THREAD_VSPACE,
    )?);
    backing.frame_base = try_alloc_slot_run(frames).ok_or(LoadFailure::InsufficientResources)?;
    for i in 0..frames {
        let error = untyped_retype_r(
            CAP_INIT_UNTYPED,
            OBJ_X86_4K_PAGE,
            PAGING_BITS,
            1,
            backing.frame_base + i,
        );
        if error != 0 {
            return load_one_driver_fail(b"frame-retype", backing.frame_base + i, error);
        }
        backing.frames_created += 1;
    }
    for i in 0..count {
        let (cap, error) = copy_cap_r(backing.frame_base + i as u64);
        if error != 0 {
            return load_one_driver_fail(b"exec-frame-copy", backing.frame_base + i as u64, error);
        }
        backing.exec_maps[i] = cap;
        let va = dst_va + i as u64 * 0x1000;
        ensure_driver_load_page_table(
            CAP_INIT_THREAD_VSPACE,
            va,
            b"exec-pt-map",
            CAP_INIT_THREAD_VSPACE,
        )?;
        let error = page_map_r(cap, va, RW_NX, CAP_INIT_THREAD_VSPACE);
        if error != 0 {
            return load_one_driver_fail(b"exec-frame-map", va, error);
        }
        backing.exec_mapped += 1;
    }
    core::ptr::write_bytes(
        dst_va as *mut u8,
        0,
        count
            .checked_mul(0x1000)
            .ok_or(LoadFailure::InsufficientResources)?,
    );
    core::ptr::copy_nonoverlapping(mapped.bytes.as_ptr(), dst_va as *mut u8, mapped.bytes.len());
    backing.host_pt = Some(ensure_driver_load_page_table(
        host_pml4,
        dst_va,
        b"host-pt-map",
        backing.vspace_cap,
    )?);
    for i in 0..count {
        let (cap, error) = copy_cap_r(backing.frame_base + i as u64);
        if error != 0 {
            return load_one_driver_fail(b"host-frame-copy", backing.frame_base + i as u64, error);
        }
        backing.host_maps[i] = cap;
        let va = dst_va + i as u64 * 0x1000;
        ensure_driver_load_page_table(host_pml4, va, b"host-pt-map", backing.vspace_cap)?;
        let error = page_map_r(cap, va, backing.rights[i], backing.vspace_cap);
        if error != 0 {
            return load_one_driver_fail(b"host-frame-map", va, error);
        }
        backing.host_mapped += 1;
    }
    crate::win32k_seh_image::register_dynamic_image(host_pml4, dst_va, res.2, &backing.rights)
        .ok_or(LoadFailure::NativeFailure)?;
    backing.exception_image = Some((dst_va, res.2));
    if !crate::win32k_provider_domain_is_current(provider) {
        return Err(LoadFailure::NativeFailure);
    }
    let identity = image_identity(backing, res);
    let owned = loading.backing.take().unwrap();
    let module = match SystemModule::new(identity, handle_identity(handle.packet_lease()), owned) {
        Ok(module) => module,
        Err((_, owned)) => {
            loading.backing = Some(owned);
            return Err(LoadFailure::NativeFailure);
        }
    };
    (&mut *core::ptr::addr_of_mut!(LOADED)).push(module);
    Ok(res)
}
