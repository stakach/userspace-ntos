//! A DLL an image imports gets `DllInitialize` when it exports one, and never `DriverEntry`:
//! `MmLoadSystemImage` calls `MmCallDllInitialize` and nothing else (#1141).

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const HOST: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const INITIALIZE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_dependency_initialize.rs");

#[test]
fn only_an_exported_dll_initialize_is_recorded() {
    let start = LAUNCH.find("unsafe fn load_hosted_dependency_images(").unwrap();
    let load = &LAUNCH[start..start + LAUNCH[start..].find("\n}\n").unwrap()];
    assert!(load.contains("lookup_loaded_dependency_export(provider, \"DllInitialize\")"));
    assert!(!load.contains("dep_offset + dep_entry_rva"));
}

#[test]
fn dependencies_are_initialized_before_the_driver_and_a_failure_stops_it() {
    let start = HOST.find("pub(crate) unsafe fn component_main(").unwrap();
    let main = &HOST[start..start + HOST[start..].find("\n}\n").unwrap()];
    let dependencies = main.find("spec.initialize_dependencies").unwrap();
    assert!(dependencies < main.find("primary_ran = true;").unwrap());
    assert!(main[dependencies..].contains("if status == 0 {"));
    assert!(!HOST.contains("component_run_support_entries"));
}

#[test]
fn dll_initialize_takes_its_own_service_key() {
    assert!(INITIALIZE.contains("nt_hosted_runtime::dll_initialize_registry_path("));
    assert!(!INITIALIZE.contains("component_driver_entry_context"));
}
