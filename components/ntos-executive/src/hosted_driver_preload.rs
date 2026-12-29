//! Resident source bytes for drivers that may start while boot AHCI is draining.
//!
//! This catalog never chooses a service. Mounted CM policy chooses the driver later; the
//! catalog only supplies the exact source bytes already read while boot storage was active.

use alloc::{string::String, vec::Vec};
use super::*;
use nt_driver_start::preload_catalog::{preload_need, Catalog, FileIdentity, PoolPin, PreloadNeed, Source};
pub(crate) use nt_driver_start::preload_catalog::PreloadReceipt;

fn resident_catalog_receipt_is_valid(catalog: &Catalog, receipt: PreloadReceipt) -> bool {
    catalog.complete()
        && catalog.receipt() == Some(receipt)
        && catalog.generation() == receipt.generation
        && catalog.pool_epoch() == receipt.pool_epoch
        && catalog.bytes() == receipt.bytes
        && crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire) == receipt.pool_epoch
        && crate::fs_loader::POOL_NEXT.load(Ordering::Acquire) >= receipt.watermark
}

pub(crate) unsafe fn receipt_is_current(receipt: PreloadReceipt) -> bool {
    let Some(catalog) = (*core::ptr::addr_of!(SOURCES)).as_ref() else { return false; };
    resident_catalog_receipt_is_valid(catalog, receipt)
        && LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire) == receipt.generation
}

pub(crate) unsafe fn current_receipt() -> Option<PreloadReceipt> {
    let receipt = {
        let catalog = (*core::ptr::addr_of!(SOURCES)).as_ref()?;
        let receipt = catalog.receipt()?;
        resident_catalog_receipt_is_valid(catalog, receipt).then_some(receipt)?
    };
    if receipt_is_current(receipt) {
        return Some(receipt);
    }
    let generation = LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire);
    if generation == receipt.generation || !crate::boot_storage_dma_handoff::boot_disk_reads_admitted() {
        return None;
    }
    let fs = crate::fs_loader::exec_fs()?;
    stage_registry_boot_sources(&fs, generation)
}

static mut SOURCES: Option<Catalog> = None;

fn preload_failure(stage: &[u8], subject: &[u8], status: u64) {
    print_str(b"[driver-preload-fail] stage=");
    print_str(stage);
    print_str(b" subject=");
    print_str(subject);
    print_str(b" status=0x");
    print_hex_u64(status);
    print_str(b"\n");
}

macro_rules! preload_or_fail {
    ($value:expr, $stage:expr, $subject:expr) => {
        match $value {
            Some(value) => value,
            None => {
                preload_failure($stage, $subject, 0);
                return None;
            }
        }
    };
}

fn dword(snapshot: &nt_config_client::HiveKeySnapshot, name: &str) -> Option<u32> {
    let value = snapshot.values.iter().find(|value| value.name.eq_ignore_ascii_case(name))?;
    (value.value_type == 4 && value.data.len() == 4)
        .then(|| u32::from_le_bytes(value.data.as_slice().try_into().unwrap()))
}

fn class_filters(snapshot: &nt_config_client::HiveKeySnapshot, value_name: &str) -> Option<Vec<String>> {
    let Some(value) = snapshot.values.iter().find(|value| value.name.eq_ignore_ascii_case(value_name)) else {
        return Some(Vec::new());
    };
    parse_filter_services(value.value_type, &value.data)
}

fn parse_filter_services(value_type: u32, data: &[u8]) -> Option<Vec<String>> {
    if value_type != 7 || data.len() < 4 || data.len() % 2 != 0 {
        return None;
    }
    let units: Vec<u16> = data.chunks_exact(2)
        .map(|bytes| u16::from_le_bytes([bytes[0], bytes[1]])).collect();
    if !units.ends_with(&[0, 0]) {
        return None;
    }
    let mut names = Vec::new();
    let mut first = 0;
    for index in 0..units.len() - 1 {
        if units[index] != 0 {
            continue;
        }
        if index == first {
            return (units.len() == 2).then_some(names);
        }
        let name = String::from_utf16(&units[first..index]).ok()?;
        if name.is_empty() || name.contains('\\') || name.contains('/') {
            return None;
        }
        names.try_reserve(1).ok()?;
        names.push(name);
        first = index + 1;
    }
    (first == units.len() - 1).then_some(names)
}

unsafe fn stage_file(
    fs: &Fat32,
    catalog: &mut Catalog,
    prior: Option<&Catalog>,
    generation: u64,
    path: &[u8],
) -> Option<Source> {
    let metadata = preload_or_fail!(crate::fs_loader::fat_open_path_metadata(fs, path), b"file-metadata", path);
    if metadata.metadata.is_directory || metadata.metadata.end_of_file == 0 {
        preload_failure(b"file-not-source", path, metadata.metadata.end_of_file);
        return None;
    }
    let file = FileIdentity {
        cluster: metadata.first_cluster,
        len: u32::try_from(metadata.metadata.end_of_file).ok()?,
        modified: metadata.metadata.last_write_time,
        file_id: metadata.metadata.file_id,
    };
    let before = crate::fs_loader::POOL_NEXT.load(Ordering::Acquire);
    let epoch = crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire);
    let source = catalog.stage_from_prior(prior, generation, path, file, before, || {
        let (va, len) = preload_or_fail!(load_file_to_pool(fs, path), b"file-read", path);
        let again = preload_or_fail!(crate::fs_loader::fat_open_path_metadata(fs, path), b"file-recheck", path);
        if again != metadata {
            preload_failure(b"file-identity-changed", path, 0);
            return None;
        }
        let start = va.checked_sub(crate::fs_loader::POOL_VADDR)?;
        let end = start.checked_add((len as u64).checked_add(0xfff)? & !0xfff)?;
        let after = crate::fs_loader::POOL_NEXT.load(Ordering::Acquire);
        Some((Source { va, len, pin: PoolPin { epoch, start, end } }, after))
    });
    if source.is_none() {
        preload_failure(b"catalog-stage", path, before);
    }
    source
}

unsafe fn stage_pe_closure(
    fs: &Fat32,
    catalog: &mut Catalog,
    prior: Option<&Catalog>,
    generation: u64,
    path: &[u8],
    depth: usize,
) -> Option<()> {
    if depth > 32 {
        preload_failure(b"pe-depth", path, depth as u64);
        return None;
    }
    let epoch = crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire);
    let watermark = crate::fs_loader::POOL_NEXT.load(Ordering::Acquire);
    let already = catalog.get(generation, path, epoch, watermark).is_some();
    let source = stage_file(fs, catalog, prior, generation, path)?;
    if already {
        return Some(());
    }
    for dependency in dependency_paths(path, source.va, source.len)? {
        stage_pe_closure(fs, catalog, prior, generation, &dependency, depth + 1)?;
    }
    Some(())
}

/// The files that the image at `path` imports, without those that already run in a domain.
pub(super) unsafe fn dependency_paths(path: &[u8], va: u64, len: u32) -> Option<Vec<Vec<u8>>> {
    let mut paths = Vec::new();
    let mut dependencies = Vec::<HostedAscii<HOSTED_DEP_PROVIDER_MAX>>::new();
    preload_or_fail!(raw_pe_collect_hosted_dependencies(va, len, &mut dependencies), b"pe-imports", path);
    for dependency in dependencies {
        if let Some((_index, singleton)) = find_hosted_provider_singleton(&dependency) {
            if singleton.image_frames == 0 || singleton.image_frames > FSD_IMAGE_MAX_FRAMES {
                preload_failure(b"provider-frames", dependency.as_str().as_bytes(), singleton.image_frames);
                return None;
            }
            match preload_or_fail!(classify_hosted_provider_domain(Some(hosted_provider_domain_descriptor(singleton))).ok(), b"provider-domain", dependency.as_str().as_bytes()) {
                HostedProviderDomainStatus::Callable(_) => continue,
                HostedProviderDomainStatus::Absent | HostedProviderDomainStatus::MetadataOnly => {}
            }
        }
        let mut dep_path = [0; HOSTED_DEP_PATH_MAX];
        let len = preload_or_fail!(hosted_dependency_path(dependency.as_str(), &mut dep_path), b"pe-import-path", dependency.as_str().as_bytes());
        paths.try_reserve(1).ok()?;
        paths.push(dep_path[..len].to_vec());
    }
    Some(paths)
}

unsafe fn stage_service(
    fs: &Fat32,
    catalog: &mut Catalog,
    prior: Option<&Catalog>,
    generation: u64,
    name: &str,
    class: nt_config_client::DriverServiceClass,
) -> Option<()> {
    let binding = match crate::config_manager_query_driver_service(name) {
        Ok(binding) => binding,
        Err(status) => {
            preload_failure(b"service-query", name.as_bytes(), status as u32 as u64);
            return None;
        }
    };
    if !binding.service_name.eq_ignore_ascii_case(name) {
        preload_failure(b"service-name", name.as_bytes(), 0);
        return None;
    }
    if binding.class != class {
        preload_failure(b"service-class", name.as_bytes(), 1);
        return None;
    }
    if binding.start_type >= 4 {
        preload_failure(b"service-start", name.as_bytes(), binding.start_type as u64);
        return None;
    }
    let path = preload_or_fail!(crate::registry_ascii_path(&binding.image_path), b"service-path", name.as_bytes());
    stage_pe_closure(fs, catalog, prior, generation, &path, 0)
}

/// Stage boot-start kernel services, file systems that start on demand and setup-class filter
/// services from one mounted CM generation. PnP still selects the actual service for each child when it starts.
pub(super) unsafe fn stage_registry_boot_sources(fs: &Fat32, generation: u64) -> Option<PreloadReceipt> {
    let prior = (*core::ptr::addr_of!(SOURCES)).as_ref();
    if generation == 0 || prior.is_some_and(|catalog| catalog.generation() >= generation) {
        preload_failure(b"entry-authority", b"boot-disk", generation);
        return None;
    }
    let capacity = preload_or_fail!(crate::fs_loader::POOL_PTS.checked_mul(0x20_0000), b"pool-capacity", b"pool");
    let epoch = crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire);
    let mut candidate = preload_or_fail!(Catalog::new(generation, crate::fs_loader::POOL_VADDR, epoch, capacity), b"catalog-create", b"pool");
    let services_path = r"\Registry\Machine\System\CurrentControlSet\Services";
    let services = match crate::config_manager_query_system_hive_key(services_path) {
        Ok(services) => services,
        Err(status) => {
            preload_failure(b"services-query", services_path.as_bytes(), status as u32 as u64);
            return None;
        }
    };
    if services.mount_generation != generation {
        preload_failure(b"services-generation", services_path.as_bytes(), services.mount_generation);
        return None;
    }
    let mut selected = 0usize;
    for service in &services.subkeys {
        let path = alloc::format!(r"{}\{}", services_path, service.name);
        let snapshot = match crate::config_manager_query_system_hive_key(&path) {
            Ok(snapshot) => snapshot,
            Err(status) => {
                preload_failure(b"key-query", path.as_bytes(), status as u32 as u64);
                return None;
            }
        };
        if snapshot.mount_generation != generation {
            preload_failure(b"key-generation", path.as_bytes(), snapshot.mount_generation);
            return None;
        }
        match preload_need(dword(&snapshot, "Start"), dword(&snapshot, "Type")) {
            Some(PreloadNeed::BootStart) => {
                stage_service(fs, &mut candidate, prior, generation, &service.name,
                    nt_config_client::DriverServiceClass::Device)?;
                selected += 1;
            }
            // Its own load reports what is missing, as it does on NT.
            Some(PreloadNeed::FileSystemOnDemand) => {
                selected += usize::from(stage_service(fs, &mut candidate, prior, generation,
                    &service.name, nt_config_client::DriverServiceClass::FileSystem).is_some());
            }
            None => {}
        }
    }
    let classes_path = r"\Registry\Machine\System\CurrentControlSet\Control\Class";
    let classes = match crate::config_manager_query_system_hive_key(classes_path) {
        Ok(classes) => classes,
        Err(status) => {
            preload_failure(b"classes-query", classes_path.as_bytes(), status as u32 as u64);
            return None;
        }
    };
    if classes.mount_generation != generation {
        preload_failure(b"classes-generation", classes_path.as_bytes(), classes.mount_generation);
        return None;
    }
    for class in &classes.subkeys {
        let path = alloc::format!(r"{}\{}", classes_path, class.name);
        let snapshot = match crate::config_manager_query_system_hive_key(&path) {
            Ok(snapshot) => snapshot,
            Err(status) => {
                preload_failure(b"key-query", path.as_bytes(), status as u32 as u64);
                return None;
            }
        };
        if snapshot.mount_generation != generation {
            preload_failure(b"key-generation", path.as_bytes(), snapshot.mount_generation);
            return None;
        }
        for value_name in ["UpperFilters", "LowerFilters"] {
            for service in preload_or_fail!(class_filters(&snapshot, value_name), b"class-filter-format", class.name.as_bytes()) {
                stage_service(fs, &mut candidate, prior, generation, &service,
                    nt_config_client::DriverServiceClass::Device)?;
                selected += 1;
            }
        }
    }
    stage_file(fs, &mut candidate, prior, generation, HOSTED_AUXILIARY_PE_PATH)?;
    if LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire) != generation {
        preload_failure(b"final-generation", b"system", LIVE_CONFIG_MANAGER_SYSTEM_PUBLISHED_GENERATION.load(Ordering::Acquire));
        return None;
    }
    if crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire) != epoch {
        preload_failure(b"final-pool-epoch", b"pool", epoch);
        return None;
    }
    let receipt = PreloadReceipt {
        generation,
        pool_epoch: epoch,
        watermark: crate::fs_loader::POOL_NEXT.load(Ordering::Acquire),
        services: selected,
        bytes: candidate.bytes(),
    };
    candidate.complete_with_receipt(receipt);
    *core::ptr::addr_of_mut!(SOURCES) = Some(candidate);
    receipt_is_current(receipt).then_some(receipt)
}

/// Whether the image at `canonical` was read ahead, and so every image it imports.
pub(super) unsafe fn holds(canonical: &[u8]) -> bool {
    pinned_source(canonical).is_some()
}

unsafe fn pinned_source(canonical: &[u8]) -> Option<(u64, u32)> {
    let epoch = crate::fs_loader::POOL_EPOCH.load(Ordering::Acquire);
    let watermark = crate::fs_loader::POOL_NEXT.load(Ordering::Acquire);
    (*core::ptr::addr_of!(SOURCES)).as_ref()
        .filter(|catalog| catalog.receipt().is_some_and(|receipt| {
            resident_catalog_receipt_is_valid(catalog, receipt)
        }))
        .and_then(|catalog| catalog.get_pinned(canonical, epoch, watermark))
        .map(|source| (source.va, source.len))
}

/// The bytes of an image that a load needs now. Once the boot disk is handed over, nothing can be
/// read here: the image was read ahead or fetched before the load began.
pub(super) unsafe fn source_for_launch(fs: &Fat32, path: &[u8]) -> Option<(u64, u32)> {
    let canonical = crate::registry_ascii_path(core::str::from_utf8(path).ok()?)?;
    let boot_reads = crate::boot_storage_dma_handoff::boot_disk_reads_admitted();
    // While the boot disk is still available, a new CM generation must first recheck the
    // selected closure and every file identity. After drain, only already pinned bytes can serve.
    let refreshed = !boot_reads || current_receipt().is_some();
    if let Some(source) = refreshed.then(|| pinned_source(&canonical)).flatten() {
        return Some(source);
    }
    if !boot_reads {
        return hosted_driver_image_fetch::source(&canonical);
    }
    load_file_to_pool(fs, &canonical)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FILE: FileIdentity = FileIdentity { cluster: 8, len: 0x801, modified: 9, file_id: 10 };
    const SOURCE: Source = Source {
        va: 0x2000,
        len: FILE.len,
        pin: PoolPin { epoch: 1, start: 0x1000, end: 0x2000 },
    };

    #[test]
    fn exact_generation_and_path_only() {
        let mut sources = Catalog::new(17, 0x1000, 1, 0x3000).unwrap();
        assert_eq!(sources.stage(17, b"windows\\drivers\\one.sys", FILE, 0x1000, || Some((SOURCE, 0x2000))), Some(SOURCE));
        assert_eq!(sources.get(17, b"WINDOWS\\DRIVERS\\ONE.SYS", 1, 0x2000), Some(SOURCE));
        assert_eq!(sources.get(18, b"windows\\drivers\\one.sys", 1, 0x2000), None);
        assert_eq!(sources.get(17, b"windows\\drivers\\other.sys", 1, 0x2000), None);
        assert_eq!(sources.get(17, b"windows/drivers/one.sys", 1, 0x2000), None);
        assert_eq!(sources.bytes(), 0x1000);
    }

    #[test]
    fn duplicate_does_not_read_or_charge_twice() {
        let mut sources = Catalog::new(1, 0x1000, 1, 0x3000).unwrap();
        assert_eq!(sources.stage(1, b"a.sys", FILE, 0x1000, || Some((SOURCE, 0x2000))), Some(SOURCE));
        assert_eq!(sources.stage(1, b"A.SYS", FILE, 0x2000, || panic!("duplicate read")), Some(SOURCE));
        assert_eq!(sources.stage(1, b"a.sys", FileIdentity { len: 0x802, ..FILE }, 0x2000, || panic!("identity changed")), None);
        assert_eq!(sources.bytes(), 0x1000);
    }

    #[test]
    fn capacity_refuses_before_read() {
        let mut sources = Catalog::new(1, 0x1000, 1, 0x2000).unwrap();
        let large = FileIdentity { len: 0x1001, ..FILE };
        assert_eq!(sources.stage(1, b"large.sys", large, 0x1000, || panic!("capacity exceeded")), None);
        assert_eq!(sources.bytes(), 0);
    }

    #[test]
    fn stale_pool_identity_or_reused_watermark_cannot_serve_source() {
        let mut sources = Catalog::new(1, 0x1000, 1, 0x3000).unwrap();
        sources.stage(1, b"a.sys", FILE, 0x1000, || Some((SOURCE, 0x2000))).unwrap();
        assert_eq!(sources.get(1, b"a.sys", 2, 0x2000), None);
        assert_eq!(sources.get(1, b"a.sys", 1, 0x1000), None);
    }

    #[test]
    fn loader_normalizes_registry_and_dos_aliases_to_one_source_path() {
        let a = crate::registry_ascii_path(r"C:\Windows\System32\drivers\disk.sys").unwrap();
        let b = crate::registry_ascii_path(r"system32\drivers\disk.sys").unwrap();
        assert_eq!(a, b);
        let mut sources = Catalog::new(1, 0x1000, 1, 0x3000).unwrap();
        sources.stage(1, &a, FILE, 0x1000, || Some((SOURCE, 0x2000))).unwrap();
        assert_eq!(sources.get(1, &b, 1, 0x2000), Some(SOURCE));
    }

    #[test]
    fn upper_and_lower_filter_multisz_requires_exact_termination() {
        let words = [b'd' as u16, b'i' as u16, b's' as u16, b'k' as u16, 0, b'p' as u16, 0, 0];
        let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
        assert_eq!(parse_filter_services(7, &bytes).unwrap(), ["disk", "p"]);
        assert_eq!(parse_filter_services(1, &bytes), None);
        assert_eq!(parse_filter_services(7, &bytes[..bytes.len() - 2]), None);
    }
}
