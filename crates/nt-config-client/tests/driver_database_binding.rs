use std::collections::BTreeMap;

use nt_config_client::{
    resolve_driver_database_binding, HiveKeySnapshot, HiveSubkeySnapshot, HiveValueSnapshot,
};

const ROOT: &str = r"\Registry\Machine\System\DriverDatabase";
const MISSING: i32 = 0xc000_0034u32 as i32;

fn key(path: &str, subkeys: &[&str], values: &[(&str, u32, Vec<u8>)]) -> HiveKeySnapshot {
    HiveKeySnapshot {
        mount_generation: 7,
        path: path.into(),
        class_name: None,
        security_descriptor: None,
        subkeys: subkeys
            .iter()
            .map(|name| HiveSubkeySnapshot {
                name: (*name).into(),
                class_name: None,
            })
            .collect(),
        values: values
            .iter()
            .map(|(name, value_type, data)| HiveValueSnapshot {
                name: (*name).into(),
                value_type: *value_type,
                data: data.clone(),
            })
            .collect(),
    }
}

fn sz(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn fixture() -> BTreeMap<String, HiveKeySnapshot> {
    let mut keys = BTreeMap::new();
    for (id, inf, package, config, service, guid) in [
        (
            "*PNP0303",
            "keyboard.inf",
            "keyboard.inf_amd64_cb5e7786929726a6",
            "PS2_Inst.NT",
            "i8042prt",
            0x4D36E96Bu32,
        ),
        (
            "*PNP0F13",
            "msmouse.inf",
            "msmouse.inf_amd64_45e9a8938dc38d9c",
            "PS2_Inst",
            "i8042prt",
            0x4D36E96Fu32,
        ),
    ] {
        let device = format!(r"{}\DeviceIds\{}", ROOT, id);
        keys.insert(device.clone(), key(&device, &[], &[(inf, 3, vec![1])]));
        let package_path = format!(r"{}\DriverPackages\{}", ROOT, package);
        let mut version = vec![0; 24];
        version[8..12].copy_from_slice(&guid.to_le_bytes());
        version[12..14].copy_from_slice(&0xE325u16.to_le_bytes());
        version[14..16].copy_from_slice(&0x11CEu16.to_le_bytes());
        version[16..24].copy_from_slice(&[0xBF, 0xC1, 0x08, 0x00, 0x2B, 0xE1, 0x03, 0x18]);
        keys.insert(
            package_path.clone(),
            key(&package_path, &[], &[("Version", 3, version)]),
        );
        let descriptor = format!(r"{}\Descriptors\{}", package_path, id);
        keys.insert(
            descriptor.clone(),
            key(&descriptor, &[], &[("Configuration", 1, sz(config))]),
        );
        let configuration = format!(r"{}\Configurations\{}", package_path, config);
        keys.insert(
            configuration.clone(),
            key(&configuration, &[], &[("Service", 1, sz(service))]),
        );
    }
    let packages = format!(r"{}\DriverPackages", ROOT);
    keys.insert(
        packages.clone(),
        key(
            &packages,
            &[
                "keyboard.inf_amd64_cb5e7786929726a6",
                "msmouse.inf_amd64_45e9a8938dc38d9c",
            ],
            &[],
        ),
    );
    keys
}

#[test]
fn released_ps2_ids_resolve_exact_driver_packages() {
    let keys = fixture();
    for (id, class) in [
        ("*PNP0303", "{4D36E96B-E325-11CE-BFC1-08002BE10318}"),
        ("*PNP0F13", "{4D36E96F-E325-11CE-BFC1-08002BE10318}"),
    ] {
        let binding =
            resolve_driver_database_binding(id, |path| keys.get(path).cloned().ok_or(MISSING))
                .unwrap()
                .unwrap();
        assert_eq!(binding.matched_id, id);
        assert_eq!(binding.service_name.as_deref(), Some("i8042prt"));
        assert_eq!(binding.class_guid, class);
    }
    assert_eq!(
        resolve_driver_database_binding("*PNP9999", |path| {
            keys.get(path).cloned().ok_or(MISSING)
        })
        .unwrap(),
        None
    );
    assert_eq!(
        resolve_driver_database_binding(r"ACPI\PNP0303", |path| {
            keys.get(path).cloned().ok_or(MISSING)
        })
        .unwrap(),
        None
    );
}

#[test]
fn installed_driverless_configuration_is_a_valid_binding() {
    let mut keys = fixture();
    let id = r"ACPI\FixedButton";
    let inf = "machine.inf";
    let package = "machine.inf_amd64_797c32efce4700bd";
    let device = format!(r"{}\DeviceIds\{}", ROOT, id);
    keys.insert(device.clone(), key(&device, &[], &[(inf, 3, vec![1])]));
    let packages = format!(r"{}\DriverPackages", ROOT);
    keys.get_mut(&packages)
        .unwrap()
        .subkeys
        .push(HiveSubkeySnapshot {
            name: package.into(),
            class_name: None,
        });
    let package_path = format!(r"{}\{}", packages, package);
    let mut version = vec![0; 24];
    version[8..12].copy_from_slice(&0x4D36E97Du32.to_le_bytes());
    keys.insert(
        package_path.clone(),
        key(&package_path, &[], &[("Version", 3, version)]),
    );
    let descriptor = format!(r"{}\Descriptors\{}", package_path, id);
    keys.insert(
        descriptor.clone(),
        key(&descriptor, &[], &[("Configuration", 1, sz("NO_DRV"))]),
    );
    let configuration = format!(r"{}\Configurations\NO_DRV", package_path);
    keys.insert(configuration.clone(), key(&configuration, &[], &[]));
    let binding =
        resolve_driver_database_binding(id, |path| keys.get(path).cloned().ok_or(MISSING))
            .unwrap()
            .unwrap();
    assert_eq!(binding.matched_id, id);
    assert_eq!(binding.service_name, None);
}

struct Package {
    inf: &'static str,
    feature_score: u8,
    signer_score: u32,
    date: u64,
    version: u64,
    service: &'static str,
}

const E1000: Package = Package {
    inf: "nete1000.inf",
    feature_score: 0xff,
    signer_score: 0x0d00_0003,
    date: 0x01d4_b1e5_6aeb_0000,
    version: 1 << 48,
    service: "e1000",
};
const E1000E: Package = Package {
    inf: "nete1000e.inf",
    service: "e1000e",
    ..E1000
};

/// The service bound to a device that every one of `packages` claims.
fn bound_service(packages: &[Package]) -> Option<String> {
    let id = r"PCI\VEN_8086&DEV_100E";
    let mut keys = BTreeMap::new();
    let mut names = Vec::new();
    let mut claims = Vec::new();
    for package in packages {
        let name = format!("{}_amd64_d61f765cf4f84f5b", package.inf);
        let path = format!(r"{}\DriverPackages\{}", ROOT, name);
        let mut version = vec![0; 48];
        version[24..32].copy_from_slice(&package.date.to_le_bytes());
        version[32..40].copy_from_slice(&package.version.to_le_bytes());
        for snapshot in [
            key(
                &path,
                &[],
                &[
                    ("Version", 3, version),
                    (
                        "SignerScore",
                        4,
                        package.signer_score.to_le_bytes().to_vec(),
                    ),
                ],
            ),
            key(
                &format!(r"{}\Descriptors\{}", path, id),
                &[],
                &[("Configuration", 1, sz("Inst.NT"))],
            ),
            key(
                &format!(r"{}\Configurations\Inst.NT", path),
                &[],
                &[("Service", 1, sz(package.service))],
            ),
        ] {
            keys.insert(snapshot.path.clone(), snapshot);
        }
        claims.push((package.inf, 3, vec![1, package.feature_score, 0, 0]));
        names.push(name);
    }
    // Registry subkeys enumerate in name order, whatever order the INFs were claimed in.
    names.sort();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    for snapshot in [
        key(&format!(r"{}\DeviceIds\{}", ROOT, id), &[], &claims),
        key(&format!(r"{}\DriverPackages", ROOT), &names, &[]),
    ] {
        keys.insert(snapshot.path.clone(), snapshot);
    }
    resolve_driver_database_binding(id, |path| keys.get(path).cloned().ok_or(MISSING))
        .expect("competing packages are an ordinary choice")
        .and_then(|binding| binding.service_name)
}

#[test]
fn the_first_inf_wins_an_exact_tie() {
    assert_eq!(bound_service(&[E1000, E1000E]).as_deref(), Some("e1000"));
    assert_eq!(bound_service(&[E1000E, E1000]).as_deref(), Some("e1000e"));
}

#[test]
fn competing_packages_rank_by_score_then_date_then_version() {
    let newer_version = Package {
        version: E1000E.version + 1,
        ..E1000E
    };
    assert_eq!(
        bound_service(&[E1000, newer_version]).as_deref(),
        Some("e1000e")
    );

    let newer_date = Package {
        date: E1000E.date + 1,
        version: 0,
        ..E1000E
    };
    assert_eq!(
        bound_service(&[E1000, newer_date]).as_deref(),
        Some("e1000e")
    );

    let better_feature = Package {
        feature_score: 0x7f,
        date: 0,
        ..E1000E
    };
    assert_eq!(
        bound_service(&[E1000, better_feature]).as_deref(),
        Some("e1000e")
    );

    // An unsigned package loses to a signed one, whatever its feature score.
    let unsigned = Package {
        signer_score: 0x8000_0000,
        feature_score: 0,
        ..E1000
    };
    assert_eq!(
        bound_service(&[unsigned, E1000E]).as_deref(),
        Some("e1000e")
    );
}

/// #1322: the caller decides which generations it admits, and all keys must share one.
#[test]
fn a_binding_is_read_from_one_generation() {
    let id = "*PNP0303";
    let read = |keys: &std::collections::BTreeMap<String, _>, moved: fn(&str) -> bool| {
        resolve_driver_database_binding(id, |path| {
            let mut key: nt_config_client::HiveKeySnapshot =
                keys.get(path).cloned().ok_or(MISSING)?;
            key.mount_generation = if moved(path) { 9 } else { 8 };
            Ok(key)
        })
    };
    let keys = fixture().into_iter().collect();
    assert_eq!(read(&keys, |_| true).unwrap().unwrap().mount_generation, 9);
    assert!(read(&keys, |path| path.ends_with("DriverPackages")).is_err());
}
