//! Host-side build tool: emit a minimal NT registry hive (nt-hive-core image format) for the
//! Config Manager to read off the boot disk. Writes `argv[1]` (default `hive.dat`). Uses std
//! (a host tool); the nt-hive-core *library* stays `no_std` — cargo builds bins only for the
//! host, and path-dep builds (the executive) don't build bins, so this is invisible there.

#[cfg(test)]
use nt_config_manager::SERVICE_BOOT_START;
use nt_config_manager::{
    encode_multi_sz, ConfigManager, SERVICE_AUTO_START, SERVICE_DEMAND_START,
    SERVICE_FILE_SYSTEM_DRIVER, SERVICE_KERNEL_DRIVER, SERVICE_SYSTEM_START,
};
#[cfg(test)]
use nt_hive_core::reactos_network_ipv4_defaults_for_interface;
use nt_hive_core::{
    encode_image, import_control_set_class_into_config_manager,
    import_control_set_critical_device_database_into_config_manager,
    import_control_set_enum_into_config_manager, import_control_set_network_into_config_manager,
    import_control_set_services_into_config_manager,
    seed_reactos_network_adapter_bindings_into_target,
    seed_reactos_network_bindings_from_config_manager_into_target,
    seed_reactos_network_setup_into_target, CellId, Hive, HiveKind,
    ReactOsNetworkAdapterBinding, ReactOsSetupSeedTarget, RegistryValueType,
};
use std::collections::BTreeMap;
use std::path::PathBuf;

const NET_CLASS_GUID: &str = "{4D36E972-E325-11CE-BFC1-08002BE10318}";
/// Source namespace of the generated additive overlay. Composition rebases this selected subtree
/// onto the persistent SYSTEM hive's independently selected control set.
const GENERATED_OVERLAY_CONTROL_SET: &str = "ControlSet001";
const E1000_DRIVER_KEY: &str = r"{4D36E972-E325-11CE-BFC1-08002BE10318}\0000";
const E1000_INSTANCE_ID: &str = r"PCI\VEN_8086&DEV_100E\3&11583659&0&18";
const E1000_EXPORT_NAME: &str = r"\Device\E1000_0000";
const E1000_INTERFACE_NAME: &str = "E1000_0000";
const E1000_DRIVER_DESC: &str = "ReactOS Intel PRO/1000 Adapter";
const DC21X4_DRIVER_DESC: &str = "Intel 21143-based PCI Ethernet Adapter";
const BOCHS_INF_RELATIVE_PATH: &str = "rust-micro/.tmp/libernt/bochsmp.inf";
#[cfg(test)]
const BOCHS_INSTANCE_ID: &str = r"PCI\VEN_1234&DEV_1111\3&11583659&0&08";
const BOCHS_DRIVER_KEY_INDEX: &str = "0000";
#[cfg(test)]
const GENERATED_HIVE_STORAGE_WINDOW: usize = 7 * 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum GeneratedHiveProfile {
    #[default]
    Production,
    PendingStartIntegration,
    LiveDeviceActionIntegration,
    SehDriverIntegration,
    SehTerminalUnhandledIntegration,
    SehTerminalExitIntegration,
    MupProviderIntegration,
    SourceIrpIntegration,
    FileAcceptance,
    FontCleanup,
    FocusObserver,
    Win32kSehProbe,
    ProcessorProbe,
    ClassOutputProbe,
}

fn generated_hive_profile_from_name(name: &str) -> Option<GeneratedHiveProfile> {
    match name.trim().to_ascii_lowercase().as_str() {
        "production" => Some(GeneratedHiveProfile::Production),
        "pending-start" => Some(GeneratedHiveProfile::PendingStartIntegration),
        "live-device-action" => Some(GeneratedHiveProfile::LiveDeviceActionIntegration),
        "seh-driver" => Some(GeneratedHiveProfile::SehDriverIntegration),
        "seh-terminal-unhandled" => Some(GeneratedHiveProfile::SehTerminalUnhandledIntegration),
        "seh-terminal-exit" => Some(GeneratedHiveProfile::SehTerminalExitIntegration),
        "mup-provider" => Some(GeneratedHiveProfile::MupProviderIntegration),
        "source-irp-integration" => Some(GeneratedHiveProfile::SourceIrpIntegration),
        "file-acceptance" => Some(GeneratedHiveProfile::FileAcceptance),
        "font-cleanup" => Some(GeneratedHiveProfile::FontCleanup),
        "focus-observer" => Some(GeneratedHiveProfile::FocusObserver),
        "win32k-seh-probe" => Some(GeneratedHiveProfile::Win32kSehProbe),
        "processor-probe" => Some(GeneratedHiveProfile::ProcessorProbe),
        "class-output-probe" => Some(GeneratedHiveProfile::ClassOutputProbe),
        _ => None,
    }
}

fn generated_hive_profile_from_env() -> GeneratedHiveProfile {
    match std::env::var("NTOS_IMAGE_PROFILE") {
        Ok(value) => generated_hive_profile_from_name(&value).unwrap_or_else(|| {
            panic!(
                "unsupported NTOS_IMAGE_PROFILE '{value}'; supported: production, pending-start, live-device-action, seh-driver, seh-terminal-unhandled, seh-terminal-exit, mup-provider, source-irp-integration, file-acceptance, font-cleanup, focus-observer, win32k-seh-probe, processor-probe, class-output-probe"
            )
        }),
        Err(std::env::VarError::NotPresent) => GeneratedHiveProfile::Production,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("NTOS_IMAGE_PROFILE must be valid UTF-8")
        }
    }
}

struct GeneratedNetworkAdapter {
    service_name: String,
    service_image_path: &'static str,
    driver_key: String,
    instance_id: String,
    pdo_name: String,
    hardware_ids: &'static [&'static str],
    compatible_ids: &'static [&'static str],
    export_name: String,
    root_device: String,
    driver_desc: &'static str,
}

const GENERATED_NETWORK_ADAPTER_MAX_COUNT: usize = 29;
const GENERATED_E1000_HARDWARE_IDS: &[&str] = &[r"PCI\VEN_8086&DEV_100E"];
const GENERATED_E1000_COMPATIBLE_IDS: &[&str] = &[r"PCI\CC_020000", r"PCI\CC_0200"];
const GENERATED_DC21X4_HARDWARE_IDS: &[&str] = &[r"PCI\VEN_1011&DEV_0019"];
const GENERATED_DC21X4_COMPATIBLE_IDS: &[&str] = &[r"PCI\CC_020000", r"PCI\CC_0200"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GeneratedNetworkAdapterKind {
    E1000,
    Dc21x4,
}

#[derive(Debug)]
struct InfEntry {
    key: String,
    values: Vec<String>,
}

#[derive(Debug)]
struct InfFile {
    sections: BTreeMap<String, Vec<InfEntry>>,
    strings: BTreeMap<String, String>,
}

#[derive(Debug, PartialEq, Eq)]
struct DisplayMiniportInstall {
    class_guid: String,
    device_desc: String,
    hardware_id: String,
    service_name: String,
    service_binary: String,
    service_type: u32,
    start_type: u32,
    error_control: u32,
    load_order_group: String,
    installed_display_drivers: Vec<String>,
    vga_compatible: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GeneratedDisplayMode {
    bits_per_pel: u32,
    width: u32,
    height: u32,
    refresh_hz: u32,
}

impl GeneratedDisplayMode {
    const DEFAULT: Self = Self {
        bits_per_pel: 32,
        width: 1024,
        height: 768,
        refresh_hz: 60,
    };

    fn validate(self) -> Self {
        assert!(
            self.bits_per_pel != 0 && self.width != 0 && self.height != 0 && self.refresh_hz != 0,
            "generated display mode fields must be nonzero"
        );
        self
    }
}

fn utf16le_sz(s: &str) -> Vec<u8> {
    let mut bytes = Vec::new();
    for unit in s.encode_utf16().chain(core::iter::once(0)) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

fn set_expand_sz(hive: &mut Hive, key: CellId, name: &str, value: &str) {
    hive.set_value(key, name, RegistryValueType::ExpandSz, utf16le_sz(value));
}

fn generated_hive_system_path(path: &str) -> Option<String> {
    let mut components = path.split('\\').filter(|component| !component.is_empty());
    if !components.next()?.eq_ignore_ascii_case("Registry")
        || !components.next()?.eq_ignore_ascii_case("Machine")
        || !components.next()?.eq_ignore_ascii_case("System")
        || !components.next()?.eq_ignore_ascii_case("CurrentControlSet")
    {
        return None;
    }

    let mut out = String::from("ControlSet001");
    for component in components {
        out.push('\\');
        out.push_str(component);
    }
    Some(out)
}

struct GeneratedHiveSetupSeedTarget<'a> {
    hive: &'a mut Hive,
}

impl ReactOsSetupSeedTarget for GeneratedHiveSetupSeedTarget<'_> {
    fn create_key(&mut self, path: &str) -> bool {
        let Some(path) = generated_hive_system_path(path) else {
            return false;
        };
        self.hive.create_key(&path);
        true
    }

    fn set_value(
        &mut self,
        path: &str,
        name: &str,
        value_type: RegistryValueType,
        data: Vec<u8>,
    ) -> bool {
        if self.value_matches(path, name, value_type, &data) {
            return false;
        }
        let Some(path) = generated_hive_system_path(path) else {
            return false;
        };
        let key = self.hive.create_key(&path);
        self.hive.set_value(key, name, value_type, data)
    }

    fn has_value(&self, path: &str, name: &str) -> bool {
        let Some(path) = generated_hive_system_path(path) else {
            return false;
        };
        self.hive
            .open_key(&path)
            .and_then(|key| self.hive.query_value(key, name))
            .is_some()
    }

    fn value_matches(
        &self,
        path: &str,
        name: &str,
        value_type: RegistryValueType,
        data: &[u8],
    ) -> bool {
        let Some(path) = generated_hive_system_path(path) else {
            return false;
        };
        self.hive
            .open_key(&path)
            .and_then(|key| self.hive.query_value(key, name))
            .is_some_and(|(existing_type, existing_data)| {
                existing_type == value_type && existing_data == data
            })
    }

    fn query_value(&self, path: &str, name: &str) -> Option<(RegistryValueType, Vec<u8>)> {
        let path = generated_hive_system_path(path)?;
        self.hive
            .open_key(&path)
            .and_then(|key| self.hive.query_value(key, name))
            .map(|(value_type, data)| (value_type, data.to_vec()))
    }
}

fn generated_pci_request(adapter_index: usize) -> u8 {
    assert!(
        adapter_index < GENERATED_NETWORK_ADAPTER_MAX_COUNT,
        "generated NIC index exceeds one PCI bus"
    );
    let dev = 3 + adapter_index as u8;
    dev << 3
}

fn generated_network_driver_key(class_index: usize) -> String {
    format!(r"{}\{:04}", NET_CLASS_GUID, class_index)
}

fn generated_e1000_adapter(
    class_index: usize,
    model_index: usize,
    adapter_index: usize,
) -> GeneratedNetworkAdapter {
    let request = generated_pci_request(adapter_index);
    let driver_key = if class_index == 0 {
        String::from(E1000_DRIVER_KEY)
    } else {
        generated_network_driver_key(class_index)
    };
    let instance_id = if adapter_index == 0 {
        String::from(E1000_INSTANCE_ID)
    } else {
        format!(r"PCI\VEN_8086&DEV_100E\3&11583659&0&{:02X}", request)
    };
    let pdo_name = if adapter_index == 0 {
        String::from(r"\Device\NTPNP_PCI0001")
    } else {
        format!(r"\Device\NTPNP_E1000_{:04}", model_index)
    };
    let export_name = if model_index == 0 {
        String::from(E1000_EXPORT_NAME)
    } else {
        format!(r"\Device\E1000_{:04}", model_index)
    };
    let root_device = if model_index == 0 {
        String::from(E1000_INTERFACE_NAME)
    } else {
        format!("E1000_{:04}", model_index)
    };
    GeneratedNetworkAdapter {
        service_name: String::from("E1000"),
        service_image_path: r"system32\drivers\e1000.sys",
        driver_key,
        instance_id,
        pdo_name,
        hardware_ids: GENERATED_E1000_HARDWARE_IDS,
        compatible_ids: GENERATED_E1000_COMPATIBLE_IDS,
        export_name,
        root_device,
        driver_desc: E1000_DRIVER_DESC,
    }
}

fn generated_dc21x4_adapter(
    class_index: usize,
    model_index: usize,
    adapter_index: usize,
) -> GeneratedNetworkAdapter {
    let request = generated_pci_request(adapter_index);
    GeneratedNetworkAdapter {
        service_name: String::from("dc21x4"),
        service_image_path: r"system32\drivers\dc21x4.sys",
        driver_key: generated_network_driver_key(class_index),
        instance_id: format!(r"PCI\VEN_1011&DEV_0019\3&11583659&0&{:02X}", request),
        pdo_name: format!(r"\Device\NTPNP_DC21X4_{:04}", model_index),
        hardware_ids: GENERATED_DC21X4_HARDWARE_IDS,
        compatible_ids: GENERATED_DC21X4_COMPATIBLE_IDS,
        export_name: format!(r"\Device\DC21X4_{:04}", model_index),
        root_device: format!("DC21X4_{:04}", model_index),
        driver_desc: DC21X4_DRIVER_DESC,
    }
}

fn generated_network_adapter(
    kind: GeneratedNetworkAdapterKind,
    class_index: usize,
    model_index: usize,
    adapter_index: usize,
) -> GeneratedNetworkAdapter {
    match kind {
        GeneratedNetworkAdapterKind::E1000 => {
            generated_e1000_adapter(class_index, model_index, adapter_index)
        }
        GeneratedNetworkAdapterKind::Dc21x4 => {
            generated_dc21x4_adapter(class_index, model_index, adapter_index)
        }
    }
}

fn generated_network_adapters(
    kinds: &[GeneratedNetworkAdapterKind],
) -> Vec<GeneratedNetworkAdapter> {
    assert!(
        !kinds.is_empty() && kinds.len() <= GENERATED_NETWORK_ADAPTER_MAX_COUNT,
        "NTOS_GENERATED_NETWORK_ADAPTERS must name 1..=29 NICs"
    );

    let mut e1000_count = 0usize;
    let mut dc21x4_count = 0usize;
    kinds
        .iter()
        .enumerate()
        .map(|(adapter_index, kind)| {
            let model_index = match kind {
                GeneratedNetworkAdapterKind::E1000 => {
                    let index = e1000_count;
                    e1000_count += 1;
                    index
                }
                GeneratedNetworkAdapterKind::Dc21x4 => {
                    let index = dc21x4_count;
                    dc21x4_count += 1;
                    index
                }
            };
            generated_network_adapter(*kind, adapter_index, model_index, adapter_index)
        })
        .collect()
}

fn generated_e1000_adapters(count: usize) -> Vec<GeneratedNetworkAdapter> {
    assert!(
        count > 0 && count <= GENERATED_NETWORK_ADAPTER_MAX_COUNT,
        "NTOS_GENERATED_E1000_COUNT must be in 1..=29"
    );
    let kinds = vec![GeneratedNetworkAdapterKind::E1000; count];
    generated_network_adapters(&kinds)
}

fn generated_e1000_count_from_env() -> usize {
    match std::env::var("NTOS_GENERATED_E1000_COUNT") {
        Ok(value) => value
            .parse::<usize>()
            .unwrap_or_else(|_| panic!("NTOS_GENERATED_E1000_COUNT must be an integer in 1..=29")),
        Err(std::env::VarError::NotPresent) => 1,
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("NTOS_GENERATED_E1000_COUNT must be valid UTF-8")
        }
    }
}

fn generated_network_adapter_kind_from_name(name: &str) -> Option<GeneratedNetworkAdapterKind> {
    match name.trim().to_ascii_lowercase().as_str() {
        "e1000" | "e1000.sys" => Some(GeneratedNetworkAdapterKind::E1000),
        "dc21x4" | "dc21x4.sys" | "tulip" => Some(GeneratedNetworkAdapterKind::Dc21x4),
        _ => None,
    }
}

fn generated_network_adapter_kinds_from_spec(spec: &str) -> Vec<GeneratedNetworkAdapterKind> {
    let mut kinds = Vec::new();
    for raw in spec.split(',') {
        let name = raw.trim();
        if name.is_empty() {
            continue;
        }
        let Some(kind) = generated_network_adapter_kind_from_name(name) else {
            panic!("unsupported generated NIC '{name}'; supported: e1000, dc21x4");
        };
        kinds.push(kind);
    }
    assert!(
        !kinds.is_empty() && kinds.len() <= GENERATED_NETWORK_ADAPTER_MAX_COUNT,
        "NTOS_GENERATED_NETWORK_ADAPTERS must name 1..=29 NICs"
    );
    kinds
}

fn generated_network_adapters_from_env() -> Vec<GeneratedNetworkAdapter> {
    match std::env::var("NTOS_GENERATED_NETWORK_ADAPTERS") {
        Ok(value) => {
            let kinds = generated_network_adapter_kinds_from_spec(&value);
            generated_network_adapters(&kinds)
        }
        Err(std::env::VarError::NotPresent) => {
            generated_e1000_adapters(generated_e1000_count_from_env())
        }
        Err(std::env::VarError::NotUnicode(_)) => {
            panic!("NTOS_GENERATED_NETWORK_ADAPTERS must be valid UTF-8")
        }
    }
}

fn generated_display_mode_from_env() -> GeneratedDisplayMode {
    fn read(name: &str, default: u32) -> u32 {
        match std::env::var(name) {
            Ok(value) => value
                .parse::<u32>()
                .unwrap_or_else(|_| panic!("{name} must be a positive 32-bit integer")),
            Err(std::env::VarError::NotPresent) => default,
            Err(std::env::VarError::NotUnicode(_)) => panic!("{name} must be valid UTF-8"),
        }
    }

    GeneratedDisplayMode {
        bits_per_pel: read(
            "NTOS_GENERATED_DISPLAY_BITS_PER_PEL",
            GeneratedDisplayMode::DEFAULT.bits_per_pel,
        ),
        width: read(
            "NTOS_GENERATED_DISPLAY_WIDTH",
            GeneratedDisplayMode::DEFAULT.width,
        ),
        height: read(
            "NTOS_GENERATED_DISPLAY_HEIGHT",
            GeneratedDisplayMode::DEFAULT.height,
        ),
        refresh_hz: read(
            "NTOS_GENERATED_DISPLAY_REFRESH_HZ",
            GeneratedDisplayMode::DEFAULT.refresh_hz,
        ),
    }
    .validate()
}

fn install_generated_network_adapter_policy(hive: &mut Hive, adapter: &GeneratedNetworkAdapter) {
    let key = hive.create_key(&format!(r"ControlSet001\Services\{}", adapter.service_name));
    set_expand_sz(hive, key, "ImagePath", adapter.service_image_path);
    hive.set_dword(key, "Type", SERVICE_KERNEL_DRIVER);
    hive.set_dword(key, "Start", SERVICE_SYSTEM_START);
    hive.set_dword(key, "ErrorControl", 0x1);
    hive.set_value(key, "Group", RegistryValueType::Sz, utf16le_sz("NDIS"));
    hive.set_value(
        key,
        "ClassGUID",
        RegistryValueType::Sz,
        utf16le_sz(NET_CLASS_GUID),
    );

    for hardware_id in adapter.hardware_ids {
        let policy_key = hardware_id.replace('\\', "#");
        let policy = hive.create_key(&format!(
            r"ControlSet001\Control\CriticalDeviceDatabase\{}",
            policy_key
        ));
        hive.set_value(
            policy,
            "ClassGUID",
            RegistryValueType::Sz,
            utf16le_sz(NET_CLASS_GUID),
        );
        hive.set_value(
            policy,
            "Service",
            RegistryValueType::Sz,
            utf16le_sz(&adapter.service_name),
        );
    }

    let class_key = hive.create_key(&format!(
        r"ControlSet001\Control\Class\{}",
        adapter.driver_key
    ));
    hive.set_value(
        class_key,
        "DriverDesc",
        RegistryValueType::Sz,
        utf16le_sz(adapter.driver_desc),
    );
    let linkage = hive.create_key(&format!(
        r"ControlSet001\Control\Class\{}\Linkage",
        adapter.driver_key
    ));
    hive.set_value(
        linkage,
        "Export",
        RegistryValueType::Sz,
        utf16le_sz(&adapter.export_name),
    );
    hive.set_value(
        linkage,
        "RootDevice",
        RegistryValueType::Sz,
        utf16le_sz(&adapter.root_device),
    );
}

fn install_generated_network_adapter_devnode(hive: &mut Hive, adapter: &GeneratedNetworkAdapter) {
    let devnode = hive.create_key(&format!(r"ControlSet001\Enum\{}", adapter.instance_id));
    hive.set_value(
        devnode,
        "Service",
        RegistryValueType::Sz,
        utf16le_sz(&adapter.service_name),
    );
    hive.set_value(
        devnode,
        "PdoName",
        RegistryValueType::Sz,
        utf16le_sz(&adapter.pdo_name),
    );
    hive.set_value(
        devnode,
        "Driver",
        RegistryValueType::Sz,
        utf16le_sz(&adapter.driver_key),
    );
    hive.set_value(
        devnode,
        "HardwareID",
        RegistryValueType::MultiSz,
        encode_multi_sz(adapter.hardware_ids),
    );
    hive.set_value(
        devnode,
        "CompatibleIDs",
        RegistryValueType::MultiSz,
        encode_multi_sz(adapter.compatible_ids),
    );
}

fn install_generated_network_adapters(
    hive: &mut Hive,
    adapters: &[GeneratedNetworkAdapter],
    initial_devnodes: usize,
) {
    assert!(initial_devnodes <= adapters.len());
    for (index, adapter) in adapters.iter().enumerate() {
        install_generated_network_adapter_policy(hive, adapter);
        if index < initial_devnodes {
            install_generated_network_adapter_devnode(hive, adapter);
        }
    }
}

fn import_generated_hive_config_manager(hive: &Hive) -> ConfigManager {
    let mut cm = ConfigManager::new();
    let _ = import_control_set_services_into_config_manager(
        hive,
        &mut cm,
        GENERATED_OVERLAY_CONTROL_SET,
    );
    let _ =
        import_control_set_enum_into_config_manager(hive, &mut cm, GENERATED_OVERLAY_CONTROL_SET);
    let _ = import_control_set_critical_device_database_into_config_manager(
        hive,
        &mut cm,
        GENERATED_OVERLAY_CONTROL_SET,
    );
    let _ =
        import_control_set_class_into_config_manager(hive, &mut cm, GENERATED_OVERLAY_CONTROL_SET);
    let _ = import_control_set_network_into_config_manager(
        hive,
        &mut cm,
        GENERATED_OVERLAY_CONTROL_SET,
    );
    cm
}

fn seed_generated_network_setup(hive: &mut Hive, adapters: &[GeneratedNetworkAdapter]) {
    let cm = import_generated_hive_config_manager(hive);
    let mut target = GeneratedHiveSetupSeedTarget { hive };
    let mut stats = seed_reactos_network_setup_into_target(&mut target);
    seed_reactos_network_bindings_from_config_manager_into_target(&mut target, &cm, &mut stats);
    let native_pending: Vec<_> = adapters
        .iter()
        .filter(|adapter| cm.devnode(&adapter.instance_id).is_none())
        .map(|adapter| {
            let class_key_path = format!(
                r"\Registry\Machine\System\CurrentControlSet\Control\Class\{}",
                adapter.driver_key
            );
            ReactOsNetworkAdapterBinding {
                instance_id: String::new(),
                linkage_key_path: format!(r"{}\Linkage", class_key_path),
                class_key_path,
                interface_name: adapter.root_device.clone(),
                device_name: adapter.export_name.clone(),
                tcpip_export_name: format!(r"\Device\Tcpip_{}", adapter.root_device),
                driver_desc: adapter.driver_desc.to_string(),
                component_id: adapter.hardware_ids[0].to_string(),
            }
        })
        .collect();
    seed_reactos_network_adapter_bindings_into_target(&mut target, &native_pending, &mut stats);
}

fn workspace_relative_path(relative: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(relative)
}

fn bochs_inf_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        out.push(cwd.join(BOCHS_INF_RELATIVE_PATH));
    }
    out.push(workspace_relative_path(BOCHS_INF_RELATIVE_PATH));
    // Host tests run in CI without a downloaded disk image. This is the exact
    // pinned source INF (its hash is recorded in rust-micro's manifest).
    #[cfg(test)]
    out.push(workspace_relative_path(
        "crates/nt-hive-core/fixtures/libernt/bochsmp.inf",
    ));
    out
}

fn decode_inf_text(bytes: &[u8]) -> Result<String, String> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = bytes[2..]
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16(&units).map_err(|err| err.to_string());
    }
    if bytes.len() % 2 == 0
        && bytes
            .chunks_exact(2)
            .take(32)
            .filter(|chunk| chunk[1] == 0)
            .count()
            >= 8
    {
        let units: Vec<u16> = bytes
            .chunks_exact(2)
            .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
            .collect();
        return String::from_utf16(&units).map_err(|err| err.to_string());
    }
    String::from_utf8(bytes.to_vec()).map_err(|err| err.to_string())
}

fn read_bochs_inf_text() -> Result<String, String> {
    let mut checked = Vec::new();
    for path in bochs_inf_candidates() {
        checked.push(path.display().to_string());
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(|err| err.to_string())?;
            return decode_inf_text(&bytes);
        }
    }
    Err(format!(
        "bochsmp.inf not found; checked {}",
        checked.join(", ")
    ))
}

fn strip_inf_comment(line: &str) -> &str {
    let mut in_quote = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quote = !in_quote,
            ';' if !in_quote => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn strip_quotes(value: &str) -> String {
    let trimmed = value.trim();
    if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        trimmed[1..trimmed.len() - 1].to_string()
    } else {
        trimmed.to_string()
    }
}

fn split_inf_values(value: &str) -> Vec<String> {
    let mut values = Vec::new();
    let mut current = String::new();
    let mut in_quote = false;
    for ch in value.chars() {
        match ch {
            '"' => {
                in_quote = !in_quote;
                current.push(ch);
            }
            ',' if !in_quote => {
                values.push(strip_quotes(&current));
                current.clear();
            }
            _ => current.push(ch),
        }
    }
    values.push(strip_quotes(&current));
    values
}

fn parse_inf_file(text: &str) -> InfFile {
    let mut sections: BTreeMap<String, Vec<InfEntry>> = BTreeMap::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = strip_inf_comment(raw)
            .trim()
            .trim_start_matches('\u{feff}')
            .trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            current = line[1..line.len() - 1].trim().to_ascii_lowercase();
            sections.entry(current.clone()).or_default();
            continue;
        }
        if current.is_empty() {
            continue;
        }
        let entry = if let Some(eq) = line.find('=') {
            InfEntry {
                key: line[..eq].trim().to_string(),
                values: split_inf_values(&line[eq + 1..]),
            }
        } else {
            let mut fields = split_inf_values(line);
            if fields.is_empty() {
                continue;
            }
            let key = fields.remove(0);
            InfEntry {
                key,
                values: fields,
            }
        };
        sections.entry(current.clone()).or_default().push(entry);
    }

    let mut strings = BTreeMap::new();
    if let Some(entries) = sections.get("strings") {
        for entry in entries {
            if let Some(value) = entry.values.first() {
                strings.insert(entry.key.to_ascii_lowercase(), strip_quotes(value));
            }
        }
    }
    InfFile { sections, strings }
}

fn resolve_inf_value(inf: &InfFile, value: &str) -> String {
    let value = strip_quotes(value);
    let mut out = String::new();
    let mut rest = value.as_str();
    while let Some(start) = rest.find('%') {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 1..];
        if let Some(end) = after_start.find('%') {
            let token = &after_start[..end];
            if let Some(replacement) = inf.strings.get(&token.to_ascii_lowercase()) {
                out.push_str(replacement);
            } else {
                out.push('%');
                out.push_str(token);
                out.push('%');
            }
            rest = &after_start[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
        }
    }
    out.push_str(rest);
    out
}

fn inf_section<'a>(inf: &'a InfFile, name: &str) -> Option<&'a [InfEntry]> {
    inf.sections
        .get(&name.to_ascii_lowercase())
        .map(Vec::as_slice)
}

fn inf_value(inf: &InfFile, section: &str, key: &str) -> Option<String> {
    inf_section(inf, section)?
        .iter()
        .find(|entry| entry.key.eq_ignore_ascii_case(key))
        .and_then(|entry| entry.values.first())
        .map(|value| resolve_inf_value(inf, value))
}

fn parse_inf_u32(value: &str) -> Option<u32> {
    let value = value.trim();
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse().ok()
    }
}

fn normalize_service_binary(path: &str) -> Option<String> {
    let path = path.trim().replace('/', r"\");
    if let Some(suffix) = path.strip_prefix(r"%12%\") {
        Some(format!(r"system32\drivers\{}", suffix))
    } else if path
        .get(..9)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(r"system32\"))
    {
        Some(path)
    } else {
        None
    }
}

fn display_install_from_inf(inf: &InfFile) -> Result<DisplayMiniportInstall, String> {
    let class_guid = inf_value(inf, "Version", "ClassGUID").ok_or("missing Version/ClassGUID")?;
    let model = inf_section(inf, "Bochs")
        .ok_or("missing Bochs model section")?
        .iter()
        .find(|entry| {
            entry
                .values
                .first()
                .is_some_and(|value| value.eq_ignore_ascii_case("Bochs"))
                && entry.values.len() >= 2
        })
        .ok_or("missing Bochs hardware model entry")?;
    let device_desc = resolve_inf_value(inf, &model.key);
    let install_section = resolve_inf_value(inf, &model.values[0]);
    let hardware_id = resolve_inf_value(inf, &model.values[1]);

    let services_section = format!("{}.Services", install_section);
    let add_service = inf_section(inf, &services_section)
        .ok_or("missing Bochs.Services section")?
        .iter()
        .find(|entry| entry.key.eq_ignore_ascii_case("AddService"))
        .ok_or("missing AddService")?;
    if add_service.values.len() < 3 {
        return Err("malformed AddService".into());
    }
    let service_name = resolve_inf_value(inf, &add_service.values[0]);
    let service_section = resolve_inf_value(inf, &add_service.values[2]);
    let service_type = inf_value(inf, &service_section, "ServiceType")
        .and_then(|value| parse_inf_u32(&value))
        .ok_or("missing ServiceType")?;
    let start_type = inf_value(inf, &service_section, "StartType")
        .and_then(|value| parse_inf_u32(&value))
        .ok_or("missing StartType")?;
    let error_control = inf_value(inf, &service_section, "ErrorControl")
        .and_then(|value| parse_inf_u32(&value))
        .ok_or("missing ErrorControl")?;
    let service_binary = inf_value(inf, &service_section, "ServiceBinary")
        .and_then(|value| normalize_service_binary(&value))
        .ok_or("missing ServiceBinary")?;
    let load_order_group =
        inf_value(inf, &service_section, "LoadOrderGroup").ok_or("missing LoadOrderGroup")?;

    let software_section = format!("{}.SoftwareSettings", install_section);
    let add_reg_section =
        inf_value(inf, &software_section, "AddReg").ok_or("missing SoftwareSettings/AddReg")?;
    let mut installed_display_drivers = Vec::new();
    let mut vga_compatible = None;
    for row in inf_section(inf, &add_reg_section).ok_or("missing AddReg section")? {
        if !row.key.eq_ignore_ascii_case("HKR") || row.values.len() < 4 {
            continue;
        }
        let value_name = resolve_inf_value(inf, &row.values[1]);
        let value_type = resolve_inf_value(inf, &row.values[2]);
        if value_name.eq_ignore_ascii_case("InstalledDisplayDrivers") {
            if parse_inf_u32(&value_type) != Some(0x0001_0000) {
                return Err("InstalledDisplayDrivers is not REG_MULTI_SZ".into());
            }
            installed_display_drivers = row.values[3..]
                .iter()
                .map(|value| resolve_inf_value(inf, value))
                .collect();
        } else if value_name.eq_ignore_ascii_case("VgaCompatible") {
            if parse_inf_u32(&value_type) != Some(0x0001_0001) {
                return Err("VgaCompatible is not REG_DWORD".into());
            }
            vga_compatible = row
                .values
                .get(3)
                .map(|value| resolve_inf_value(inf, value))
                .and_then(|value| parse_inf_u32(&value));
        }
    }
    if installed_display_drivers.is_empty() {
        return Err("missing InstalledDisplayDrivers".into());
    }

    Ok(DisplayMiniportInstall {
        class_guid,
        device_desc,
        hardware_id,
        service_name,
        service_binary,
        service_type,
        start_type,
        error_control,
        load_order_group,
        installed_display_drivers,
        vga_compatible: vga_compatible.ok_or("missing VgaCompatible")?,
    })
}

fn bochs_display_install_from_staged_inf() -> Result<DisplayMiniportInstall, String> {
    let text = read_bochs_inf_text()?;
    let inf = parse_inf_file(&text);
    display_install_from_inf(&inf)
}

fn install_display_miniport(
    hive: &mut Hive,
    install: &DisplayMiniportInstall,
    mode: GeneratedDisplayMode,
) {
    let service = hive.create_key(&format!(r"ControlSet001\Services\{}", install.service_name));
    hive.set_value(
        service,
        "ImagePath",
        RegistryValueType::ExpandSz,
        utf16le_sz(&install.service_binary),
    );
    hive.set_dword(service, "Type", install.service_type);
    hive.set_dword(service, "Start", install.start_type);
    hive.set_dword(service, "ErrorControl", install.error_control);
    hive.set_value(
        service,
        "Group",
        RegistryValueType::Sz,
        utf16le_sz(&install.load_order_group),
    );
    hive.set_value(
        service,
        "ClassGUID",
        RegistryValueType::Sz,
        utf16le_sz(&install.class_guid),
    );

    let driver_key = format!(r"{}\{}", install.class_guid, BOCHS_DRIVER_KEY_INDEX);
    let policy = hive.create_key(&format!(
        r"ControlSet001\Control\CriticalDeviceDatabase\{}",
        install.hardware_id.replace('\\', "#")
    ));
    hive.set_value(
        policy,
        "Service",
        RegistryValueType::Sz,
        utf16le_sz(&install.service_name),
    );
    hive.set_value(
        policy,
        "ClassGUID",
        RegistryValueType::Sz,
        utf16le_sz(&install.class_guid),
    );

    let class_key = hive.create_key(&format!(r"ControlSet001\Control\Class\{}", driver_key));
    hive.set_value(
        class_key,
        "DriverDesc",
        RegistryValueType::Sz,
        utf16le_sz(&install.device_desc),
    );
    hive.set_value(
        class_key,
        "MatchingDeviceId",
        RegistryValueType::Sz,
        utf16le_sz(&install.hardware_id),
    );
    hive.set_value(
        class_key,
        "InstalledDisplayDrivers",
        RegistryValueType::MultiSz,
        encode_multi_sz(
            &install
                .installed_display_drivers
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
    );
    hive.set_dword(class_key, "VgaCompatible", install.vga_compatible);

    let device = hive.create_key(&format!(
        r"ControlSet001\Services\{}\Device0",
        install.service_name
    ));
    hive.set_value(
        device,
        "InstalledDisplayDrivers",
        RegistryValueType::MultiSz,
        encode_multi_sz(
            &install
                .installed_display_drivers
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
        ),
    );
    hive.set_value(
        device,
        "Device Description",
        RegistryValueType::Sz,
        utf16le_sz(&install.device_desc),
    );
    hive.set_dword(device, "VgaCompatible", install.vga_compatible);
    for (name, value) in [
        ("DefaultSettings.BitsPerPel", mode.bits_per_pel),
        ("DefaultSettings.XResolution", mode.width),
        ("DefaultSettings.YResolution", mode.height),
        ("DefaultSettings.VRefresh", mode.refresh_hz),
        ("DefaultSettings.Flags", 0),
        ("DefaultSettings.XPanning", 0),
        ("DefaultSettings.YPanning", 0),
        ("DefaultSettings.Orientation", 0),
        ("DefaultSettings.FixedOutput", 0),
    ] {
        hive.set_dword(device, name, value);
    }
}

struct GeneratedRootPnpFixture<'a> {
    service_name: &'a str,
    image_path: &'a str,
    start: u32,
    hardware_id: &'a str,
    compatible_ids: &'a [&'a str],
    pdo_name_prefix: &'a str,
    instance_count: u32,
}

fn install_root_pnp_fixture(hive: &mut Hive, fixture: GeneratedRootPnpFixture<'_>) {
    let service = hive.create_key(&format!(r"ControlSet001\Services\{}", fixture.service_name));
    hive.set_value(
        service,
        "ImagePath",
        RegistryValueType::ExpandSz,
        utf16le_sz(fixture.image_path),
    );
    hive.set_dword(service, "Type", SERVICE_KERNEL_DRIVER);
    hive.set_dword(service, "Start", fixture.start);
    hive.set_dword(service, "ErrorControl", 0x1);

    for instance in 1..=fixture.instance_count {
        let devnode = hive.create_key(&format!(
            r"ControlSet001\Enum\{}\{:04}",
            fixture.hardware_id, instance
        ));
        hive.set_value(
            devnode,
            "Service",
            RegistryValueType::Sz,
            utf16le_sz(fixture.service_name),
        );
        hive.set_value(
            devnode,
            "PdoName",
            RegistryValueType::Sz,
            utf16le_sz(&format!(
                r"\Device\{}{:04}",
                fixture.pdo_name_prefix, instance
            )),
        );
        hive.set_value(
            devnode,
            "HardwareID",
            RegistryValueType::MultiSz,
            encode_multi_sz(&[fixture.hardware_id]),
        );
        if !fixture.compatible_ids.is_empty() {
            hive.set_value(
                devnode,
                "CompatibleIDs",
                RegistryValueType::MultiSz,
                encode_multi_sz(fixture.compatible_ids),
            );
        }
    }
}

/// Off when absent, as shipped.
const LAST_KNOWN_GOOD_POLICY: &str =
    r"ControlSet001\Control\Session Manager\Configuration Manager\LastKnownGood";

fn build_hive_with_configuration(
    network_adapters: Vec<GeneratedNetworkAdapter>,
    display_mode: GeneratedDisplayMode,
    profile: GeneratedHiveProfile,
) -> Hive {
    let mut hive = Hive::new(HiveKind::System);
    let select = hive.create_key("Select");
    hive.set_dword(select, "Current", 1);
    hive.set_dword(select, "Default", 1);
    hive.set_dword(select, "LastKnownGood", 1);
    hive.set_dword(select, "Failed", 0);
    if profile == GeneratedHiveProfile::FileAcceptance {
        let manager = hive.create_key(r"ControlSet001\Control\Session Manager");
        hive.set_value(manager, "BootExecute", RegistryValueType::MultiSz,
            encode_multi_sz(&["file_acceptance"]));
        // The accepted boot saves its control set, which the next boot's test finds.
        let policy = hive.create_key(LAST_KNOWN_GOOD_POLICY);
        hive.set_dword(policy, "Enabled", 1);
    }
    if profile == GeneratedHiveProfile::FontCleanup {
        let manager = hive.create_key(r"ControlSet001\Control\Session Manager");
        hive.set_value(manager, "BootExecute", RegistryValueType::MultiSz,
            encode_multi_sz(&["font_run_setup"]));
    }
    if profile == GeneratedHiveProfile::FocusObserver {
        let manager = hive.create_key(r"ControlSet001\Control\Session Manager");
        hive.set_value(manager, "BootExecute", RegistryValueType::MultiSz,
            encode_multi_sz(&["focus_run_setup"]));
    }
    if profile == GeneratedHiveProfile::Win32kSehProbe {
        let manager = hive.create_key(r"ControlSet001\Control\Session Manager");
        hive.set_value(manager, "BootExecute", RegistryValueType::MultiSz,
            encode_multi_sz(&["seh_probe_run_setup"]));
    }
    // A recognizable marker the executive reads back: ...\NtosTest\Answer = REG_DWORD 42.
    let key = hive.create_key(r"ControlSet001\Services\NtosTest");
    hive.set_dword(key, "Answer", 42);

    // Driver-launch proof fixture. The executive must discover this through service metadata just
    // like a boot/system driver, not through a compiled-in driver list.
    let key = hive.create_key(r"ControlSet001\Services\IrpFsdTest");
    hive.set_value(
        key,
        "ImagePath",
        RegistryValueType::ExpandSz,
        utf16le_sz(r"system32\drivers\IrpFsdTest.sys"),
    );
    hive.set_dword(key, "Type", SERVICE_FILE_SYSTEM_DRIVER);
    hive.set_dword(key, "Start", SERVICE_SYSTEM_START);
    hive.set_dword(key, "ErrorControl", 0x1);

    if profile == GeneratedHiveProfile::PendingStartIntegration {
        let native_load = hive.create_key(r"ControlSet001\Services\NativeLoadTest");
        hive.set_value(
            native_load,
            "ImagePath",
            RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\IrpFsdTest.sys"),
        );
        hive.set_dword(native_load, "Type", SERVICE_FILE_SYSTEM_DRIVER);
        hive.set_dword(native_load, "Start", SERVICE_AUTO_START);
        hive.set_dword(native_load, "ErrorControl", 0x1);

        install_root_pnp_fixture(
            &mut hive,
            GeneratedRootPnpFixture {
                service_name: "PendingStartTest",
                image_path: r"system32\drivers\PendingStartTest.sys",
                start: SERVICE_DEMAND_START,
                hardware_id: r"ROOT\USERSPACE_NTOS_PENDING_START",
                compatible_ids: &[],
                pdo_name_prefix: "NTPNP_PENDING",
                instance_count: 2,
            },
        );
    }

    if matches!(
        profile,
        GeneratedHiveProfile::SehDriverIntegration
            | GeneratedHiveProfile::SehTerminalUnhandledIntegration
            | GeneratedHiveProfile::SehTerminalExitIntegration
    ) {
        let seh_driver = hive.create_key(r"ControlSet001\Services\SehDriverTest");
        hive.set_value(
            seh_driver,
            "ImagePath",
            RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\driver_seh.sys"),
        );
        hive.set_dword(seh_driver, "Type", SERVICE_FILE_SYSTEM_DRIVER);
        hive.set_dword(seh_driver, "Start", SERVICE_SYSTEM_START);
        hive.set_dword(seh_driver, "ErrorControl", 0x1);
        hive.set_value(
            seh_driver,
            "Group",
            RegistryValueType::Sz,
            utf16le_sz("File System"),
        );
    }

    if profile == GeneratedHiveProfile::MupProviderIntegration {
        let provider = hive.create_key(r"ControlSet001\Services\NtosMupProviderTest");
        hive.set_value(
            provider,
            "ImagePath",
            RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\mup_provider.sys"),
        );
        hive.set_dword(provider, "Type", SERVICE_FILE_SYSTEM_DRIVER);
        hive.set_dword(provider, "Start", SERVICE_SYSTEM_START);
        hive.set_dword(provider, "ErrorControl", 0x1);
        hive.set_value(
            provider,
            "Group",
            RegistryValueType::Sz,
            utf16le_sz("File System"),
        );
        let read_source = hive.create_key(r"ControlSet001\Services\NtosReadForwardTest");
        hive.set_value(
            read_source,
            "ImagePath",
            RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\read_forward.sys"),
        );
        hive.set_dword(read_source, "Type", SERVICE_FILE_SYSTEM_DRIVER);
        hive.set_dword(read_source, "Start", SERVICE_SYSTEM_START);
        hive.set_dword(read_source, "ErrorControl", 0x1);
        hive.set_value(
            read_source,
            "Group",
            RegistryValueType::Sz,
            utf16le_sz("File System"),
        );
    }

    if profile == GeneratedHiveProfile::SourceIrpIntegration {
        let service = hive.create_key(r"ControlSet001\Services\SourceIrpProbeTarget");
        hive.set_value(service, "ImagePath", RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\source_irp_target.sys"));
        hive.set_dword(service, "Type", SERVICE_FILE_SYSTEM_DRIVER);
        hive.set_dword(service, "Start", SERVICE_SYSTEM_START);
        hive.set_dword(service, "ErrorControl", 1);
        hive.set_value(service, "Group", RegistryValueType::Sz, utf16le_sz("File System"));
        let parameters = hive.create_key(r"ControlSet001\Services\SourceIrpProbeTarget\Parameters");
        for (name, value) in [
            ("ProbeDeviceName", r"\Device\SourceIrpProbe"),
            ("ProbeSourceImage", "source_irp_probe.sys"),
            ("ProbeSourceExport", "SourceIrpProbe"),
        ] {
            hive.set_value(parameters, name, RegistryValueType::Sz, utf16le_sz(value));
        }
    }

    // These profiles boot their fixture without running setup, so the image carries the network
    // configuration that setup would write. Every other profile leaves it to setup.
    let network_fixture_devnodes = match profile {
        GeneratedHiveProfile::PendingStartIntegration
        | GeneratedHiveProfile::MupProviderIntegration
        | GeneratedHiveProfile::SourceIrpIntegration
        | GeneratedHiveProfile::FileAcceptance
        | GeneratedHiveProfile::SehDriverIntegration
        | GeneratedHiveProfile::SehTerminalUnhandledIntegration
        | GeneratedHiveProfile::SehTerminalExitIntegration => {
            Some(network_adapters.len())
        }
        GeneratedHiveProfile::LiveDeviceActionIntegration => {
            assert!(
                network_adapters.len() >= 2,
                "live-device-action profile requires at least two generated NICs"
            );
            Some(1)
        }
        GeneratedHiveProfile::Production
        | GeneratedHiveProfile::FontCleanup
        | GeneratedHiveProfile::FocusObserver
        | GeneratedHiveProfile::Win32kSehProbe
        | GeneratedHiveProfile::ProcessorProbe
        | GeneratedHiveProfile::ClassOutputProbe => None,
    };
    if let Some(initial_devnodes) = network_fixture_devnodes {
        install_generated_network_adapters(&mut hive, &network_adapters, initial_devnodes);
        seed_generated_network_setup(&mut hive, &network_adapters);
    }

    let bochs = bochs_display_install_from_staged_inf()
        .expect("pinned LiberNT bochsmp.inf must describe the display miniport");
    install_display_miniport(&mut hive, &bochs, display_mode.validate());

    hive
}

#[cfg(test)]
fn build_hive_with_network_adapters(network_adapters: Vec<GeneratedNetworkAdapter>) -> Hive {
    build_hive_with_configuration(
        network_adapters,
        GeneratedDisplayMode::DEFAULT,
        GeneratedHiveProfile::Production,
    )
}

/// A profile that boots without setup and so carries the network fixture.
#[cfg(test)]
fn build_network_fixture_hive() -> Hive {
    build_hive_with_configuration(
        generated_e1000_adapters(1),
        GeneratedDisplayMode::DEFAULT,
        GeneratedHiveProfile::MupProviderIntegration,
    )
}

#[cfg(test)]
fn build_hive() -> Hive {
    build_hive_with_network_adapters(generated_e1000_adapters(1))
}

fn main() {
    let out = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "hive.dat".to_string());
    let hive = build_hive_with_configuration(
        generated_network_adapters_from_env(),
        generated_display_mode_from_env(),
        generated_hive_profile_from_env(),
    );
    let bytes = encode_image(&hive);
    std::fs::write(&out, &bytes).expect("write hive image");
    eprintln!("gen_hive: wrote {} ({} bytes)", out, bytes.len());
}

#[cfg(test)]
mod tests {
    use super::*;
    use nt_hive_core::{compose_system_hive_overlay, decode_image};

    const TEST_INSTALLED_SERVICE_GROUP_ORDER: &[&str] = &[
        "Video",
        "File System",
        "PlugPlay",
        "NDIS Wrapper",
        "PNP_TDI",
        "NDIS",
        "TDI",
    ];

    #[test]
    fn generated_hive_declares_its_source_control_set() {
        let hive = build_hive();
        let selected = hive.current_control_set().expect("generated selection");
        assert_eq!(selected.number(), 1);
        assert_eq!(selected.as_str(), "ControlSet001");
        let select = hive.open_key("Select").expect("Select key");
        assert_eq!(hive.query_dword(select, "Default"), Some(1));
        assert_eq!(hive.query_dword(select, "LastKnownGood"), Some(1));
        assert_eq!(hive.query_dword(select, "Failed"), Some(0));
    }

    #[test]
    fn generated_hive_profile_parser_is_exact_and_fail_closed() {
        assert_eq!(
            generated_hive_profile_from_name("production"),
            Some(GeneratedHiveProfile::Production)
        );
        assert_eq!(
            generated_hive_profile_from_name("pending-start"),
            Some(GeneratedHiveProfile::PendingStartIntegration)
        );
        assert_eq!(
            generated_hive_profile_from_name("live-device-action"),
            Some(GeneratedHiveProfile::LiveDeviceActionIntegration)
        );
        assert_eq!(
            generated_hive_profile_from_name("seh-driver"),
            Some(GeneratedHiveProfile::SehDriverIntegration)
        );
        assert_eq!(
            generated_hive_profile_from_name("seh-terminal-unhandled"),
            Some(GeneratedHiveProfile::SehTerminalUnhandledIntegration)
        );
        assert_eq!(
            generated_hive_profile_from_name("seh-terminal-exit"),
            Some(GeneratedHiveProfile::SehTerminalExitIntegration)
        );
        assert_eq!(
            generated_hive_profile_from_name("mup-provider"),
            Some(GeneratedHiveProfile::MupProviderIntegration)
        );
        assert_eq!(generated_hive_profile_from_name("pending"), None);
        assert_eq!(generated_hive_profile_from_name("processor-probe"),
                   Some(GeneratedHiveProfile::ProcessorProbe));
        assert_eq!(generated_hive_profile_from_name("class-output-probe"),
                   Some(GeneratedHiveProfile::ClassOutputProbe));
        assert_eq!(generated_hive_profile_from_name(""), None);
    }

    #[test]
    fn processor_probe_keeps_the_production_startup_hive() {
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::ProcessorProbe,
        );
        assert!(hive.open_key(r"ControlSet001\Control\Session Manager").is_none());
    }

    #[test]
    fn generated_hive_declares_irp_fsd_test_service() {
        let hive = build_hive();
        let key = hive
            .open_key(r"ControlSet001\Services\IrpFsdTest")
            .expect("service key");
        assert_eq!(hive.query_dword(key, "Type"), Some(0x2));
        assert_eq!(hive.query_dword(key, "Start"), Some(0x1));
        assert_eq!(
            hive.query_value(key, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\IrpFsdTest.sys").as_slice()
            ))
        );
    }

    #[test]
    fn generated_hive_omits_synthetic_dma_pnp_driver() {
        let hive = build_hive();
        assert!(hive
            .open_key(r"ControlSet001\Services\DmaPnpPowerTest")
            .is_none());
        assert!(hive
            .open_key(r"ControlSet001\Enum\ROOT\USERSPACE_NTOS_DMA\0001")
            .is_none());
    }

    #[test]
    fn production_hive_omits_pending_start_fixture() {
        let hive = build_hive();
        assert!(hive
            .open_key(r"ControlSet001\Services\NativeLoadTest")
            .is_none());
        assert!(hive
            .open_key(r"ControlSet001\Services\PendingStartTest")
            .is_none());
        for instance in ["0001", "0002"] {
            assert!(hive
                .open_key(&format!(
                    r"ControlSet001\Enum\ROOT\USERSPACE_NTOS_PENDING_START\{}",
                    instance
                ))
                .is_none());
        }
    }

    #[test]
    fn seh_driver_profile_declares_only_its_native_driver_service() {
        let production = build_hive();
        assert!(production
            .open_key(r"ControlSet001\Services\SehDriverTest")
            .is_none());

        for profile in [
            GeneratedHiveProfile::SehDriverIntegration,
            GeneratedHiveProfile::SehTerminalUnhandledIntegration,
            GeneratedHiveProfile::SehTerminalExitIntegration,
        ] {
            let hive = build_hive_with_configuration(
                generated_e1000_adapters(1),
                GeneratedDisplayMode::DEFAULT,
                profile,
            );
            let key = hive
                .open_key(r"ControlSet001\Services\SehDriverTest")
                .expect("native SEH driver service");
            assert_eq!(hive.query_dword(key, "Type"), Some(SERVICE_FILE_SYSTEM_DRIVER));
            assert_eq!(hive.query_dword(key, "Start"), Some(SERVICE_SYSTEM_START));
            assert_eq!(
                hive.query_value(key, "ImagePath"),
                Some((
                    RegistryValueType::ExpandSz,
                    utf16le_sz(r"system32\drivers\driver_seh.sys").as_slice()
                ))
            );
            assert_eq!(
                hive.query_value(key, "Group"),
                Some((RegistryValueType::Sz, utf16le_sz("File System").as_slice()))
            );
            assert!(hive
                .open_key(r"ControlSet001\Services\PendingStartTest")
                .is_none());
        }
    }

    #[test]
    fn file_acceptance_profile_is_native_bootexecute_only() {
        assert_eq!(generated_hive_profile_from_name("file-acceptance"),
                   Some(GeneratedHiveProfile::FileAcceptance));
        let path = r"ControlSet001\Control\Session Manager";
        let production = build_hive();
        assert!(production.open_key(path)
            .and_then(|key| production.query_value(key, "BootExecute")).is_none());
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::FileAcceptance,
        );
        let manager = hive.open_key(path).unwrap();
        assert_eq!(hive.query_value(manager, "BootExecute"),
            Some((RegistryValueType::MultiSz, encode_multi_sz(&["file_acceptance"]).as_slice())));
        assert!(hive.open_key(r"ControlSet001\Services\SourceIrpProbeTarget").is_none());
        assert!(hive.open_key(r"ControlSet001\Services\NtosMupProviderTest").is_none());
        assert!(production.open_key(LAST_KNOWN_GOOD_POLICY).is_none());
        let policy = hive.open_key(LAST_KNOWN_GOOD_POLICY).unwrap();
        assert_eq!(hive.query_dword(policy, "Enabled"), Some(1));
    }

    #[test]
    fn source_irp_profile_declares_metadata_without_production_fixture() {
        assert!(build_hive().open_key(r"ControlSet001\Services\SourceIrpProbeTarget").is_none());
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::SourceIrpIntegration,
        );
        let key = hive.open_key(r"ControlSet001\Services\SourceIrpProbeTarget").unwrap();
        assert_eq!(hive.query_dword(key, "Type"), Some(SERVICE_FILE_SYSTEM_DRIVER));
        assert_eq!(hive.query_dword(key, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(hive.query_value(key, "ImagePath"), Some((RegistryValueType::ExpandSz,
            utf16le_sz(r"system32\drivers\source_irp_target.sys").as_slice())));
        let parameters = hive.open_key(r"ControlSet001\Services\SourceIrpProbeTarget\Parameters").unwrap();
        for (name, expected) in [
            ("ProbeDeviceName", r"\Device\SourceIrpProbe"),
            ("ProbeSourceImage", "source_irp_probe.sys"),
            ("ProbeSourceExport", "SourceIrpProbe"),
        ] {
            assert_eq!(hive.query_value(parameters, name),
                       Some((RegistryValueType::Sz, utf16le_sz(expected).as_slice())));
        }
        assert_eq!(generated_hive_profile_from_name("source-irp-integration"),
                   Some(GeneratedHiveProfile::SourceIrpIntegration));
    }

    #[test]
    fn font_cleanup_profile_uses_native_setup_without_replacing_the_shell() {
        assert_eq!(generated_hive_profile_from_name("font-cleanup"),
                   Some(GeneratedHiveProfile::FontCleanup));
        let production = build_hive();
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::FontCleanup,
        );
        let path = r"ControlSet001\Control\Session Manager";
        assert!(production.open_key(path)
            .and_then(|key| production.query_value(key, "BootExecute")).is_none());
        let manager = hive.open_key(path).expect("native test setup command");
        assert_eq!(hive.query_value(manager, "BootExecute"),
            Some((RegistryValueType::MultiSz, encode_multi_sz(&["font_run_setup"]).as_slice())));
        // SOFTWARE Run is installed by public NT registry calls, not a wrong SYSTEM namespace.
        assert!(hive.open_key(r"Software\Microsoft\Windows\CurrentVersion\Run").is_none());
        assert!(hive.query_value(manager, "Shell").is_none());
        assert!(hive.query_value(manager, "Userinit").is_none());
        for service in ["SourceIrpProbeTarget", "NtosMupProviderTest", "SehDriverTest"] {
            assert!(hive.open_key(&format!(r"ControlSet001\Services\{}", service)).is_none());
        }
    }

    #[test]
    fn focus_observer_profile_uses_real_run_setup_only_in_isolated_system_hive() {
        assert_eq!(generated_hive_profile_from_name("focus-observer"),
                   Some(GeneratedHiveProfile::FocusObserver));
        let production = build_hive();
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::FocusObserver,
        );
        let path = r"ControlSet001\Control\Session Manager";
        assert!(production.open_key(path)
            .and_then(|key| production.query_value(key, "BootExecute")).is_none());
        let manager = hive.open_key(path).expect("focus observer native setup");
        assert_eq!(hive.query_value(manager, "BootExecute"),
            Some((RegistryValueType::MultiSz,
                  encode_multi_sz(&["focus_run_setup"]).as_slice())));
        // The setup uses the real SOFTWARE Run key through NT calls at boot.
        assert!(hive.open_key(r"Software\Microsoft\Windows\CurrentVersion\Run").is_none());
        assert!(hive.query_value(manager, "Shell").is_none());
        assert!(hive.query_value(manager, "Userinit").is_none());
    }

    #[test]
    fn win32k_seh_probe_profile_uses_native_setup_without_replacing_the_shell() {
        let profile = generated_hive_profile_from_name("win32k-seh-probe")
            .expect("isolated win32k SEH probe profile");
        let production = build_hive();
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            profile,
        );
        let path = r"ControlSet001\Control\Session Manager";
        assert!(production.open_key(path)
            .and_then(|key| production.query_value(key, "BootExecute")).is_none());
        let manager = hive.open_key(path).expect("native probe setup command");
        assert_eq!(hive.query_value(manager, "BootExecute"),
            Some((RegistryValueType::MultiSz,
                  encode_multi_sz(&["seh_probe_run_setup"]).as_slice())));
        assert!(hive.open_key(r"Software\Microsoft\Windows\CurrentVersion\Run").is_none());
        assert!(hive.query_value(manager, "Shell").is_none());
        assert!(hive.query_value(manager, "Userinit").is_none());
    }

    #[test]
    fn class_output_probe_profile_preserves_production_hive_and_shell() {
        let profile = generated_hive_profile_from_name("class-output-probe")
            .expect("isolated GUI class-output profile");
        let production = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::Production,
        );
        let probe = build_hive_with_configuration(
            generated_e1000_adapters(1), GeneratedDisplayMode::DEFAULT,
            profile,
        );
        assert_eq!(encode_image(&probe), encode_image(&production));
        let manager = r"ControlSet001\Control\Session Manager";
        assert!(probe.open_key(manager)
            .and_then(|key| probe.query_value(key, "BootExecute")).is_none());
    }

    #[test]
    fn production_and_font_overlays_preserve_imported_livecd_startup() {
        let mut imported = Hive::new(HiveKind::System);
        let select = imported.create_key("Select");
        imported.set_dword(select, "Current", 2);
        let setup = imported.create_key("Setup");
        imported.set_dword(setup, "SetupType", 1);
        imported.set_dword(setup, "SystemSetupInProgress", 1);
        let command = utf16le_sz("setup -mini");
        imported.set_value(setup, "CmdLine", RegistryValueType::ExpandSz, command.clone());
        let plugplay = imported.create_key(r"ControlSet002\Services\PlugPlay");
        imported.set_dword(plugplay, "Start", 3);
        let manager = imported.create_key(r"ControlSet002\Control\Session Manager");
        imported.set_value(
            manager,
            "BootExecute",
            RegistryValueType::MultiSz,
            encode_multi_sz(&[]),
        );
        imported.finish_clean_import();

        // ReactOS winlogon RunSetup consumes this real CmdLine; syssetup InstallLiveCD
        // then launches userinit. Generated driver/test metadata must not bypass that path.
        // This fixture intentionally has an empty imported BootExecute list and does not
        // assert preservation/merging semantics for a populated list.
        for profile in [
            GeneratedHiveProfile::Production,
            GeneratedHiveProfile::FontCleanup,
            GeneratedHiveProfile::FocusObserver,
        ] {
            let generated = build_hive_with_configuration(
                generated_e1000_adapters(1),
                GeneratedDisplayMode::DEFAULT,
                profile,
            );
            let composed = compose_system_hive_overlay(&imported, &generated)
                .expect("compose generated overlay with imported LiveCD SYSTEM");
            assert_eq!(composed.current_control_set().unwrap().number(), 2);
            let setup = composed
                .open_key("Setup")
                .expect("imported Setup key retained");
            assert_eq!(composed.query_dword(setup, "SetupType"), Some(1));
            assert_eq!(composed.query_dword(setup, "SystemSetupInProgress"), Some(1));
            assert_eq!(
                composed.query_value(setup, "CmdLine"),
                Some((RegistryValueType::ExpandSz, command.as_slice()))
            );
            let plugplay = composed
                .open_key(r"ControlSet002\Services\PlugPlay")
                .expect("imported PlugPlay service retained");
            assert_eq!(composed.query_dword(plugplay, "Start"), Some(3));
            let manager = composed
                .open_key(r"ControlSet002\Control\Session Manager")
                .expect("selected control set retains Session Manager");
            let expected = match profile {
                GeneratedHiveProfile::Production => encode_multi_sz(&[]),
                GeneratedHiveProfile::FontCleanup => encode_multi_sz(&["font_run_setup"]),
                GeneratedHiveProfile::FocusObserver => encode_multi_sz(&["focus_run_setup"]),
                _ => unreachable!(),
            };
            assert_eq!(
                composed.query_value(manager, "BootExecute"),
                Some((RegistryValueType::MultiSz, expected.as_slice()))
            );
        }
    }

    #[test]
    fn mup_provider_profile_declares_native_provider_and_read_source() {
        let production = build_hive();
        assert!(production
            .open_key(r"ControlSet001\Services\NtosMupProviderTest")
            .is_none());
        assert!(production
            .open_key(r"ControlSet001\Services\NtosReadForwardTest")
            .is_none());
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1),
            GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::MupProviderIntegration,
        );
        let key = hive
            .open_key(r"ControlSet001\Services\NtosMupProviderTest")
            .expect("native Mup provider service");
        assert_eq!(hive.query_dword(key, "Type"), Some(SERVICE_FILE_SYSTEM_DRIVER));
        assert_eq!(hive.query_dword(key, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(
            hive.query_value(key, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\mup_provider.sys").as_slice()
            ))
        );
        let source = hive
            .open_key(r"ControlSet001\Services\NtosReadForwardTest")
            .expect("native READ source service");
        assert_eq!(hive.query_dword(source, "Type"), Some(SERVICE_FILE_SYSTEM_DRIVER));
        assert_eq!(hive.query_dword(source, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(
            hive.query_value(source, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\read_forward.sys").as_slice()
            ))
        );
    }

    #[test]
    fn pending_start_profile_declares_two_demand_start_devnodes() {
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1),
            GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::PendingStartIntegration,
        );
        let key = hive
            .open_key(r"ControlSet001\Services\PendingStartTest")
            .expect("service key");
        assert_eq!(hive.query_dword(key, "Type"), Some(SERVICE_KERNEL_DRIVER));
        assert_eq!(hive.query_dword(key, "Start"), Some(SERVICE_DEMAND_START));
        assert_eq!(
            hive.query_value(key, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\PendingStartTest.sys").as_slice()
            ))
        );

        let native_load = hive
            .open_key(r"ControlSet001\Services\NativeLoadTest")
            .expect("native-load integration service");
        assert_eq!(
            hive.query_dword(native_load, "Type"),
            Some(SERVICE_FILE_SYSTEM_DRIVER)
        );
        assert_eq!(
            hive.query_dword(native_load, "Start"),
            Some(SERVICE_AUTO_START)
        );

        for (instance, pdo_name) in [
            ("0001", r"\Device\NTPNP_PENDING0001"),
            ("0002", r"\Device\NTPNP_PENDING0002"),
        ] {
            let devnode = hive
                .open_key(&format!(
                    r"ControlSet001\Enum\ROOT\USERSPACE_NTOS_PENDING_START\{}",
                    instance
                ))
                .expect("pending START devnode");
            assert_eq!(
                hive.query_value(devnode, "Service"),
                Some((
                    RegistryValueType::Sz,
                    utf16le_sz("PendingStartTest").as_slice()
                ))
            );
            assert_eq!(
                hive.query_value(devnode, "PdoName"),
                Some((RegistryValueType::Sz, utf16le_sz(pdo_name).as_slice()))
            );
        }

        let cm = import_generated_hive_config_manager(&hive);
        assert!(cm
            .boot_system_pnp_driver_bindings()
            .iter()
            .all(|binding| binding.service.name != "PendingStartTest"));
        let demand = cm.demand_start_pnp_driver_bindings();
        let binding = demand
            .iter()
            .find(|binding| binding.service.name == "PendingStartTest")
            .expect("demand-start driver binding");
        assert_eq!(binding.service.start_type, Some(SERVICE_DEMAND_START));
        assert_eq!(binding.devnodes.len(), 2);
        assert_eq!(
            binding.devnodes[0].instance_id,
            r"ROOT\USERSPACE_NTOS_PENDING_START\0001"
        );
        assert_eq!(
            binding.devnodes[1].instance_id,
            r"ROOT\USERSPACE_NTOS_PENDING_START\0002"
        );
    }

    #[test]
    fn live_device_action_profile_withholds_only_unreported_nic_devnodes() {
        let adapters = generated_e1000_adapters(2);
        let first_instance = adapters[0].instance_id.clone();
        let second_instance = adapters[1].instance_id.clone();
        let second_driver_key = adapters[1].driver_key.clone();
        let hive = build_hive_with_configuration(
            adapters,
            GeneratedDisplayMode::DEFAULT,
            GeneratedHiveProfile::LiveDeviceActionIntegration,
        );

        assert!(hive
            .open_key(&format!(r"ControlSet001\Enum\{}", first_instance))
            .is_some());
        assert!(hive
            .open_key(&format!(r"ControlSet001\Enum\{}", second_instance))
            .is_none());
        assert!(hive
            .open_key(&format!(
                r"ControlSet001\Control\Class\{}\Linkage",
                second_driver_key
            ))
            .is_some());

        let policy = hive
            .open_key(r"ControlSet001\Control\CriticalDeviceDatabase\PCI#VEN_8086&DEV_100E")
            .expect("generated E1000 critical-device policy");
        assert_eq!(
            hive.query_value(policy, "Service"),
            Some((RegistryValueType::Sz, utf16le_sz("E1000").as_slice()))
        );
        assert_eq!(
            hive.query_value(policy, "ClassGUID"),
            Some((RegistryValueType::Sz, utf16le_sz(NET_CLASS_GUID).as_slice()))
        );

        let cm = import_generated_hive_config_manager(&hive);
        assert!(cm.devnode(&first_instance).is_some());
        assert!(cm.devnode(&second_instance).is_none());
        let binding = cm
            .resolve_critical_device_id(r"PCI\VEN_8086&DEV_100E")
            .expect("valid generated hardware id")
            .expect("generated E1000 policy resolves");
        assert_eq!(binding.service_name.as_deref(), Some("E1000"));
        assert_eq!(binding.class_guid, NET_CLASS_GUID);
    }

    #[test]
    fn profiles_that_run_setup_leave_the_network_to_it() {
        for profile in [
            GeneratedHiveProfile::Production,
            GeneratedHiveProfile::FontCleanup,
            GeneratedHiveProfile::FocusObserver,
            GeneratedHiveProfile::Win32kSehProbe,
            GeneratedHiveProfile::ProcessorProbe,
            GeneratedHiveProfile::ClassOutputProbe,
        ] {
            let hive = build_hive_with_configuration(
                generated_e1000_adapters(1),
                GeneratedDisplayMode::DEFAULT,
                profile,
            );
            for key in [
                r"Services\E1000",
                r"Services\Ndis",
                r"Services\Tcpip",
                r"Services\Afd",
                r"Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}",
                r"Control\Network",
                r"Control\CriticalDeviceDatabase\PCI#VEN_8086&DEV_100E",
            ] {
                assert!(
                    hive.open_key(&format!(r"ControlSet001\{key}")).is_none(),
                    "{profile:?} image must not write {key}, which setup installs"
                );
            }
        }
    }

    #[test]
    fn desktop_profiles_wait_for_native_pci_relation_identity() {
        for profile in [GeneratedHiveProfile::Production, GeneratedHiveProfile::FontCleanup,
                        GeneratedHiveProfile::FocusObserver] {
            let hive = build_hive_with_configuration(
                generated_e1000_adapters(1),
                GeneratedDisplayMode::DEFAULT,
                profile,
            );
            for instance in [E1000_INSTANCE_ID, BOCHS_INSTANCE_ID] {
                assert!(
                    hive.open_key(&format!(r"ControlSet001\Enum\{}", instance)).is_none(),
                    "{profile:?} generated PCI instance must not compete with a native bus relation"
                );
            }
            let bochs_policy = hive
                .open_key(r"ControlSet001\Control\CriticalDeviceDatabase\PCI#VEN_1234&DEV_1111")
                .expect("native Bochs PCI hardware ID must select its installed miniport");
            assert_eq!(
                hive.query_value(bochs_policy, "Service"),
                Some((RegistryValueType::Sz, utf16le_sz("bochsmp").as_slice()))
            );
        }
    }

    #[test]
    fn generated_hive_declares_registry_selected_e1000_pci_driver() {
        let hive = build_network_fixture_hive();
        let key = hive
            .open_key(r"ControlSet001\Services\E1000")
            .expect("service key");
        assert_eq!(hive.query_dword(key, "Type"), Some(SERVICE_KERNEL_DRIVER));
        assert_eq!(hive.query_dword(key, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(
            hive.query_value(key, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\e1000.sys").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(key, "Group"),
            Some((RegistryValueType::Sz, utf16le_sz("NDIS").as_slice()))
        );
        assert_eq!(
            hive.query_value(key, "ClassGUID"),
            Some((RegistryValueType::Sz, utf16le_sz(NET_CLASS_GUID).as_slice()))
        );

        let dn = hive
            .open_key(r"ControlSet001\Control\CriticalDeviceDatabase\PCI#VEN_8086&DEV_100E")
            .expect("native PCI hardware policy");
        assert_eq!(
            hive.query_value(dn, "Service"),
            Some((RegistryValueType::Sz, utf16le_sz("E1000").as_slice()))
        );
        assert_eq!(
            hive.query_value(dn, "ClassGUID"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(NET_CLASS_GUID).as_slice()
            ))
        );

        let class_key = hive
            .open_key(r"ControlSet001\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0000")
            .expect("network class key");
        assert_eq!(
            hive.query_value(class_key, "DriverDesc"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(E1000_DRIVER_DESC).as_slice()
            ))
        );

        let linkage = hive
            .open_key(
                r"ControlSet001\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0000\Linkage",
            )
            .expect("linkage key");
        assert_eq!(
            hive.query_value(linkage, "Export"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(E1000_EXPORT_NAME).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(linkage, "RootDevice"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(E1000_INTERFACE_NAME).as_slice()
            ))
        );
    }

    #[test]
    fn generated_network_adapter_spec_accepts_packet_array_miniport_model() {
        assert_eq!(
            generated_network_adapter_kinds_from_spec("e1000, dc21x4, tulip"),
            vec![
                GeneratedNetworkAdapterKind::E1000,
                GeneratedNetworkAdapterKind::Dc21x4,
                GeneratedNetworkAdapterKind::Dc21x4,
            ]
        );
    }

    #[test]
    fn generated_hive_can_declare_registry_selected_dc21x4_packet_array_driver() {
        let adapters = generated_network_adapters(&[
            GeneratedNetworkAdapterKind::E1000,
            GeneratedNetworkAdapterKind::Dc21x4,
        ]);
        let mut hive = Hive::new(HiveKind::System);
        install_generated_network_adapters(&mut hive, &adapters, adapters.len());
        seed_generated_network_setup(&mut hive, &adapters);

        let service = hive
            .open_key(r"ControlSet001\Services\dc21x4")
            .expect("dc21x4 service key");
        assert_eq!(
            hive.query_dword(service, "Type"),
            Some(SERVICE_KERNEL_DRIVER)
        );
        assert_eq!(
            hive.query_dword(service, "Start"),
            Some(SERVICE_SYSTEM_START)
        );
        assert_eq!(
            hive.query_value(service, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\dc21x4.sys").as_slice()
            ))
        );

        let devnode = hive
            .open_key(r"ControlSet001\Enum\PCI\VEN_1011&DEV_0019\3&11583659&0&20")
            .expect("dc21x4 PCI devnode");
        assert_eq!(
            hive.query_value(devnode, "Service"),
            Some((RegistryValueType::Sz, utf16le_sz("dc21x4").as_slice()))
        );
        assert_eq!(
            hive.query_value(devnode, "Driver"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(r"{4D36E972-E325-11CE-BFC1-08002BE10318}\0001").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(devnode, "HardwareID"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[r"PCI\VEN_1011&DEV_0019"]).as_slice()
            ))
        );

        let class_key = hive
            .open_key(r"ControlSet001\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0001")
            .expect("dc21x4 class key");
        assert_eq!(
            hive.query_value(class_key, "DriverDesc"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(DC21X4_DRIVER_DESC).as_slice()
            ))
        );
        let linkage = hive
            .open_key(
                r"ControlSet001\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0001\Linkage",
            )
            .expect("dc21x4 linkage key");
        assert_eq!(
            hive.query_value(linkage, "Export"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(r"\Device\DC21X4_0000").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(linkage, "RootDevice"),
            Some((RegistryValueType::Sz, utf16le_sz("DC21X4_0000").as_slice()))
        );

        let tcpip_linkage = hive
            .open_key(r"ControlSet001\Services\Tcpip\Linkage")
            .expect("Tcpip linkage");
        assert_eq!(
            hive.query_value(tcpip_linkage, "Bind"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[r"\Device\DC21X4_0000", E1000_EXPORT_NAME]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Export"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[r"\Device\Tcpip_DC21X4_0000", r"\Device\Tcpip_E1000_0000"])
                    .as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Route"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&["DC21X4_0000", E1000_INTERFACE_NAME]).as_slice()
            ))
        );
    }

    #[test]
    fn generated_hive_declares_network_stack_driver_services() {
        let hive = build_network_fixture_hive();
        assert!(hive
            .open_key(r"ControlSet001\Control\ServiceGroupOrder")
            .is_none());

        let ndis = hive
            .open_key(r"ControlSet001\Services\Ndis")
            .expect("Ndis service");
        assert_eq!(hive.query_dword(ndis, "Type"), Some(SERVICE_KERNEL_DRIVER));
        assert_eq!(hive.query_dword(ndis, "Start"), Some(SERVICE_BOOT_START));
        assert_eq!(
            hive.query_value(ndis, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\ndis.sys").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(ndis, "Group"),
            Some((RegistryValueType::Sz, utf16le_sz("NDIS Wrapper").as_slice()))
        );

        let tcpip = hive
            .open_key(r"ControlSet001\Services\Tcpip")
            .expect("Tcpip service");
        assert_eq!(hive.query_dword(tcpip, "Type"), Some(SERVICE_KERNEL_DRIVER));
        assert_eq!(hive.query_dword(tcpip, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(
            hive.query_value(tcpip, "Group"),
            Some((RegistryValueType::Sz, utf16le_sz("PNP_TDI").as_slice()))
        );
        let tcpip_params = hive
            .open_key(r"ControlSet001\Services\Tcpip\Parameters")
            .expect("Tcpip Parameters");
        assert_eq!(
            hive.query_value(tcpip_params, "DataBasePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"%SystemRoot%\System32\drivers\etc").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_params, "Hostname"),
            Some((RegistryValueType::Sz, utf16le_sz("ROSHost").as_slice()))
        );
        assert_eq!(hive.query_dword(tcpip_params, "IPEnableRouter"), Some(0));
        let tcpip_linkage = hive
            .open_key(r"ControlSet001\Services\Tcpip\Linkage")
            .expect("Tcpip Linkage");
        assert_eq!(
            hive.query_value(tcpip_linkage, "Bind"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[E1000_EXPORT_NAME]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Export"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[r"\Device\Tcpip_E1000_0000"]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Route"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[E1000_INTERFACE_NAME]).as_slice()
            ))
        );
        let tcpip_interface = hive
            .open_key(r"ControlSet001\Services\Tcpip\Parameters\Interfaces\E1000_0000")
            .expect("Tcpip interface");
        let ipv4 = reactos_network_ipv4_defaults_for_interface(E1000_INTERFACE_NAME);
        assert_eq!(hive.query_dword(tcpip_interface, "EnableDHCP"), Some(0));
        assert_eq!(
            hive.query_value(tcpip_interface, "IPAddress"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[ipv4.address_string().as_str()]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_interface, "DefaultGateway"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[ipv4.default_gateway_string().as_str()]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_interface, "SubnetMask"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[ipv4.subnet_mask_string().as_str()]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_dword(tcpip_interface, "InterfaceMetric"),
            Some(0)
        );

        let afd = hive
            .open_key(r"ControlSet001\Services\Afd")
            .expect("Afd service");
        assert_eq!(hive.query_dword(afd, "Type"), Some(SERVICE_KERNEL_DRIVER));
        assert_eq!(hive.query_dword(afd, "Start"), Some(SERVICE_SYSTEM_START));
        assert_eq!(
            hive.query_value(afd, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\afd.sys").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(afd, "Group"),
            Some((RegistryValueType::Sz, utf16le_sz("TDI").as_slice()))
        );
    }

    #[test]
    fn generated_hive_orders_network_drivers_through_config_manager() {
        let mut hive = build_network_fixture_hive();
        let group_key = hive.create_key(r"ControlSet001\Control\ServiceGroupOrder");
        hive.set_value(
            group_key,
            "List",
            RegistryValueType::MultiSz,
            encode_multi_sz(TEST_INSTALLED_SERVICE_GROUP_ORDER),
        );
        let mut cm = nt_config_manager::ConfigManager::new();
        assert_ne!(
            nt_hive_core::import_control_set_services_into_config_manager(
                &hive,
                &mut cm,
                GENERATED_OVERLAY_CONTROL_SET
            ),
            0
        );
        assert_eq!(
            nt_hive_core::import_control_set_service_group_order_into_config_manager(
                &hive,
                &mut cm,
                GENERATED_OVERLAY_CONTROL_SET
            ),
            1
        );
        let names: Vec<String> = cm
            .boot_system_driver_candidates()
            .into_iter()
            .map(|service| service.name)
            .collect();

        let position = |name: &str| {
            names
                .iter()
                .position(|candidate| candidate.eq_ignore_ascii_case(name))
                .expect("driver service present")
        };
        assert!(position("Ndis") < position("Tcpip"));
        assert!(position("Tcpip") < position("E1000"));
        assert!(position("E1000") < position("Afd"));
    }

    #[test]
    fn generated_overlay_preserves_installed_service_group_order() {
        let generated = build_hive();
        assert!(generated
            .open_key(r"ControlSet001\Control\ServiceGroupOrder")
            .is_none());

        let mut installed = Hive::new(HiveKind::System);
        let select = installed.create_key("Select");
        installed.set_dword(select, "Current", 2);
        let group_key = installed.create_key(r"ControlSet002\Control\ServiceGroupOrder");
        installed.set_value(
            group_key,
            "List",
            RegistryValueType::MultiSz,
            encode_multi_sz(TEST_INSTALLED_SERVICE_GROUP_ORDER),
        );
        installed.finish_clean_import();

        let composed = compose_system_hive_overlay(&installed, &generated)
            .expect("compose generated SYSTEM overlay");
        let group_key = composed
            .open_key(r"ControlSet002\Control\ServiceGroupOrder")
            .expect("installed service group order retained");
        assert_eq!(
            composed.query_value(group_key, "List"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(TEST_INSTALLED_SERVICE_GROUP_ORDER).as_slice()
            ))
        );
    }

    #[test]
    fn generated_network_setup_derives_multiple_adapter_bindings() {
        let adapters = generated_e1000_adapters(2);
        let mut hive = Hive::new(HiveKind::System);
        install_generated_network_adapters(&mut hive, &adapters, adapters.len());
        seed_generated_network_setup(&mut hive, &adapters);

        let tcpip_linkage = hive
            .open_key(r"ControlSet001\Services\Tcpip\Linkage")
            .expect("Tcpip linkage");
        assert_eq!(
            hive.query_value(tcpip_linkage, "Bind"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[E1000_EXPORT_NAME, r"\Device\E1000_0001"]).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Export"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[r"\Device\Tcpip_E1000_0000", r"\Device\Tcpip_E1000_0001"])
                    .as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(tcpip_linkage, "Route"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&[E1000_INTERFACE_NAME, "E1000_0001"]).as_slice()
            ))
        );

        for interface in [E1000_INTERFACE_NAME, "E1000_0001"] {
            let key = hive
                .open_key(&format!(
                    r"ControlSet001\Services\Tcpip\Parameters\Interfaces\{}",
                    interface
                ))
                .expect("TCPIP interface");
            let ipv4 = reactos_network_ipv4_defaults_for_interface(interface);
            assert_eq!(hive.query_dword(key, "EnableDHCP"), Some(0));
            assert_eq!(
                hive.query_value(key, "IPAddress"),
                Some((
                    RegistryValueType::MultiSz,
                    encode_multi_sz(&[ipv4.address_string().as_str()]).as_slice()
                ))
            );
            assert_eq!(
                hive.query_value(key, "DefaultGateway"),
                Some((
                    RegistryValueType::MultiSz,
                    encode_multi_sz(&[ipv4.default_gateway_string().as_str()]).as_slice()
                ))
            );
        }
    }

    #[test]
    fn generated_hive_declares_inf_installed_bochs_display_driver() {
        let install = bochs_display_install_from_staged_inf().expect("bochs INF parses");
        assert_eq!(install.class_guid, "{4D36E968-E325-11CE-BFC1-08002BE10318}");
        assert_eq!(install.hardware_id, r"PCI\VEN_1234&DEV_1111");
        assert_eq!(install.service_name, "bochsmp");
        assert_eq!(install.service_binary, r"system32\drivers\bochsmp.sys");
        assert_eq!(install.service_type, SERVICE_KERNEL_DRIVER);
        assert_eq!(install.start_type, SERVICE_DEMAND_START);
        assert_eq!(
            install.installed_display_drivers,
            vec![String::from("framebuf")]
        );

        let hive = build_hive();
        let service = hive
            .open_key(r"ControlSet001\Services\bochsmp")
            .expect("display service");
        assert_eq!(
            hive.query_dword(service, "Type"),
            Some(SERVICE_KERNEL_DRIVER)
        );
        assert_eq!(
            hive.query_dword(service, "Start"),
            Some(SERVICE_DEMAND_START)
        );
        assert_eq!(
            hive.query_value(service, "ImagePath"),
            Some((
                RegistryValueType::ExpandSz,
                utf16le_sz(r"system32\drivers\bochsmp.sys").as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(service, "ClassGUID"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz("{4D36E968-E325-11CE-BFC1-08002BE10318}").as_slice()
            ))
        );

        let devnode = hive
            .open_key(r"ControlSet001\Control\CriticalDeviceDatabase\PCI#VEN_1234&DEV_1111")
            .expect("display hardware policy");
        assert_eq!(
            hive.query_value(devnode, "Service"),
            Some((RegistryValueType::Sz, utf16le_sz("bochsmp").as_slice()))
        );
        assert_eq!(
            hive.query_value(devnode, "ClassGUID"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz("{4D36E968-E325-11CE-BFC1-08002BE10318}").as_slice()
            ))
        );

        let device0 = hive
            .open_key(r"ControlSet001\Services\bochsmp\Device0")
            .expect("display Device0");
        assert_eq!(
            hive.query_value(device0, "InstalledDisplayDrivers"),
            Some((
                RegistryValueType::MultiSz,
                encode_multi_sz(&["framebuf"]).as_slice()
            ))
        );
        assert_eq!(hive.query_dword(device0, "VgaCompatible"), Some(0));
        for (name, value) in [
            ("DefaultSettings.BitsPerPel", 32),
            ("DefaultSettings.XResolution", 1024),
            ("DefaultSettings.YResolution", 768),
            ("DefaultSettings.VRefresh", 60),
            ("DefaultSettings.Flags", 0),
            ("DefaultSettings.XPanning", 0),
            ("DefaultSettings.YPanning", 0),
            ("DefaultSettings.Orientation", 0),
            ("DefaultSettings.FixedOutput", 0),
        ] {
            assert_eq!(hive.query_dword(device0, name), Some(value));
        }
    }

    #[test]
    fn generated_hive_display_defaults_are_image_configuration() {
        let mode = GeneratedDisplayMode {
            bits_per_pel: 16,
            width: 800,
            height: 600,
            refresh_hz: 75,
        };
        let hive = build_hive_with_configuration(
            generated_e1000_adapters(1),
            mode,
            GeneratedHiveProfile::Production,
        );
        let device0 = hive
            .open_key(r"ControlSet001\Services\bochsmp\Device0")
            .expect("display Device0");

        assert_eq!(
            hive.query_dword(device0, "DefaultSettings.BitsPerPel"),
            Some(mode.bits_per_pel)
        );
        assert_eq!(
            hive.query_dword(device0, "DefaultSettings.XResolution"),
            Some(mode.width)
        );
        assert_eq!(
            hive.query_dword(device0, "DefaultSettings.YResolution"),
            Some(mode.height)
        );
        assert_eq!(
            hive.query_dword(device0, "DefaultSettings.VRefresh"),
            Some(mode.refresh_hz)
        );
    }

    #[test]
    fn generated_hive_image_decodes_and_fits_storage_window() {
        for (profile, count) in [
            (GeneratedHiveProfile::Production, 1),
            (GeneratedHiveProfile::PendingStartIntegration, 1),
            (GeneratedHiveProfile::LiveDeviceActionIntegration, 2),
            (GeneratedHiveProfile::SehDriverIntegration, 1),
            (GeneratedHiveProfile::SehTerminalUnhandledIntegration, 1),
            (GeneratedHiveProfile::SehTerminalExitIntegration, 1),
            (GeneratedHiveProfile::MupProviderIntegration, 1),
            (GeneratedHiveProfile::SourceIrpIntegration, 1),
            (GeneratedHiveProfile::FontCleanup, 1),
            (GeneratedHiveProfile::FocusObserver, 1),
            (GeneratedHiveProfile::ClassOutputProbe, 1),
        ] {
            let bytes = encode_image(&build_hive_with_configuration(
                generated_e1000_adapters(count),
                GeneratedDisplayMode::DEFAULT,
                profile,
            ));
            assert!(bytes.len() <= GENERATED_HIVE_STORAGE_WINDOW);
            decode_image(&bytes).expect("generated hive profile decodes");
        }

        let bytes = encode_image(&build_network_fixture_hive());
        let hive = decode_image(&bytes).expect("network fixture hive decodes");
        let linkage = hive
            .open_key(
                r"ControlSet001\Control\Class\{4D36E972-E325-11CE-BFC1-08002BE10318}\0000\Linkage",
            )
            .expect("linkage key");
        assert_eq!(
            hive.query_value(linkage, "Export"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(E1000_EXPORT_NAME).as_slice()
            ))
        );
        assert_eq!(
            hive.query_value(linkage, "RootDevice"),
            Some((
                RegistryValueType::Sz,
                utf16le_sz(E1000_INTERFACE_NAME).as_slice()
            ))
        );
    }

    #[test]
    fn decoded_generated_hive_import_keeps_network_setup_idempotent() {
        let bytes = encode_image(&build_network_fixture_hive());
        let hive = decode_image(&bytes).expect("generated hive decodes");
        let mut cm = import_generated_hive_config_manager(&hive);

        let devnodes_before = cm.devnode_count();
        assert_eq!(devnodes_before, 1);
        let stats = nt_hive_core::seed_reactos_network_setup_in_config_manager(&mut cm);
        assert_eq!(stats, nt_hive_core::ReactOsNetworkSetupSeedStats::default());
        assert_eq!(cm.devnode_count(), devnodes_before);

        let tcpip_linkage = cm
            .registry()
            .open_key(r"\Registry\Machine\System\CurrentControlSet\Services\Tcpip\Linkage")
            .expect("TCPIP linkage");
        assert_eq!(
            cm.registry().query_multi_string(tcpip_linkage, "Bind"),
            Some(vec![String::from(E1000_EXPORT_NAME)])
        );
        assert!(cm.devnode(E1000_INSTANCE_ID).is_some());
        let e1000 = cm
            .resolve_critical_device_id(r"PCI\VEN_8086&DEV_100E")
            .unwrap()
            .expect("native E1000 policy");
        assert_eq!(e1000.service_name.as_deref(), Some("E1000"));
    }
}
