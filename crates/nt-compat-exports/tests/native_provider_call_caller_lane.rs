//! #1163: a provider Call belongs to the lane that made it. ndis runs a protocol's `NdisRequest`
//! on an export worker while its primary waits in the protocol's bind, and that worker calls the
//! miniport back with pointers into its own stack and its own bank. The gate must publish the
//! arguments in the worker's bank, and the root must resolve that bank and those pointers.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

fn block<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let begin = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[begin..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[begin..begin + end]
}

#[test]
fn gates_publish_arguments_in_the_calling_lanes_bank() {
    for gate in ["s_hosted_provider_export_gate_body", "s_hosted_provider_callback_gate_body"] {
        let body = block(DRIVER, &format!("extern \"win64\" fn {gate}("), "\n}\n");
        assert!(body.contains("publish_hosted_provider_arguments(&arguments, caller_rsp)"), "{gate}");
        assert!(!body.contains("FSD_SHARED_VADDR"), "{gate} names the primary's bank");
    }
    let publish = block(DRIVER, "unsafe fn publish_hosted_provider_arguments(", "\n}\n");
    assert!(publish.contains("hosted_component_resource_shared_va()"));
}

#[test]
fn callback_adapters_translate_pointers_of_the_calling_thread() {
    let adapters = block(
        DRIVER,
        "unsafe fn service_ndis_initialize_callback(",
        "unsafe fn hosted_provider_miniport_binding_by_adapter_context(",
    );
    let direct: String = adapters.split_whitespace().collect();
    assert!(!direct.contains("component_to_exec_va_for_instance(provider_instance,provider_inst,"));
    let service = block(DRIVER, "pub(crate) unsafe fn service_hosted_provider_callback(", "\n}\n");
    assert!(service.contains("hosted_provider_call_source(provider_channel, provider_instance)"));
}

#[test]
fn root_resolves_the_calling_lane_and_its_windows() {
    let functions = block(
        DRIVER,
        "unsafe fn hosted_provider_call_instance(",
        "fn hosted_irq_instance_by_shared_va(",
    );
    let window = block(DRIVER, "struct HostedProviderMarshalWindow {", "/// Root-authenticated");
    let dir = std::env::temp_dir().join(format!("nt-provider-call-lane-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, format!("{SUPPORT}\n#[derive(Clone, Copy)]\n{window}\n{functions}\n{CASES}"))
        .unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let run = Command::new(&binary).output().unwrap();
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stdout));
}

const SUPPORT: &str = r#"
const FSD_SHARED_VADDR: u64 = 0x10_0000;
const SH_PROVIDER_EXPORT_MARSHAL_BASE: u64 = 0x800;
const SH_PROVIDER_EXPORT_MARSHAL_BYTES: u64 = 0x800;
const FSD_WORKER_STACK_FRAMES: u64 = 2;
const FSD_ARG_FRAMES: u64 = 1;
#[derive(Clone, Copy, Debug, PartialEq)] struct DriverInstance(u64);
#[derive(Clone, Copy)] struct Bank { component: u64, executive: u64, bytes: u64,
    arg_component: Option<u64>, arg_executive: Option<u64> }
#[derive(Clone, Copy)] struct HostedDriverThreadRuntime { instance: usize, domain: u64, tcb: u64,
    pml4: u64, component_slot: usize, exec_alias_slot: u64, shared_bank: Option<Bank> }
static mut HOSTED_DRIVER_THREAD_RUNTIMES: Option<Vec<HostedDriverThreadRuntime>> = None;
mod spawn_hosts { pub struct PumpChannel { pub tcb: u64, pub pml4: u64, pub shared_va: u64,
    pub physical_domain: Option<u64> } }
fn lane(shared: u64, bank: u64, index: usize) -> Option<(usize, DriverInstance)> {
    (shared == bank).then_some((index, DriverInstance(bank)))
}
fn instance_by_shared_va(shared: u64) -> Option<(usize, DriverInstance)> { lane(shared, 0x1000, 7) }
mod hosted_class_irp_lane { use super::*;
    pub unsafe fn instance_for_shared(shared: u64) -> Option<(usize, DriverInstance)> { lane(shared, 0x2000, 7) } }
mod hosted_provider_export_lane { use super::*;
    pub unsafe fn instance_for_shared(shared: u64) -> Option<(usize, DriverInstance)> { lane(shared, 0x3000, 7) } }
fn hosted_worker_component_base_for_slot(slot: usize) -> Option<u64> { Some(0x40_0000 + slot as u64 * 0x1_0000) }
fn hosted_worker_exec_base_for_alias(slot: u64) -> Option<u64> { Some(0x80_0000 + slot * 0x1_0000) }
fn translate_component_range(va: u64, bytes: u64, base: u64, len: u64, exec: u64) -> Option<u64> {
    (va >= base && va.checked_add(bytes)? <= base + len).then(|| exec + (va - base))
}
#[derive(Clone, Copy)] struct HostedProviderMarshalWindowSource {
    target_exact: Option<HostedProviderMarshalWindow>,
    source_windows: [Option<HostedProviderMarshalWindow>; 2] }
impl HostedProviderMarshalWindowSource {
    const LEGACY_SHARED_BANK: Self = Self { target_exact: None, source_windows: [None; 2] };
}
"#;

const CASES: &str = r#"
#[test]
fn every_lane_with_a_full_bank_resolves() { unsafe {
    for shared in [0x1000, 0x2000, 0x3000] {
        assert_eq!(hosted_provider_call_instance(shared), Some((7, DriverInstance(shared))));
    }
    assert_eq!(hosted_provider_call_instance(0x4000), None);
} }

#[test]
fn only_the_calling_thread_supplies_windows() { unsafe {
    let row = |tcb, slot| HostedDriverThreadRuntime { instance: 7, domain: 5, tcb, pml4: 9,
        component_slot: slot, exec_alias_slot: slot as u64 + 2,
        shared_bank: Some(Bank { component: 0x60_0000, executive: 0x90_0000, bytes: 0x1000,
            arg_component: Some(0x60_1000), arg_executive: Some(0x90_1000) }) };
    HOSTED_DRIVER_THREAD_RUNTIMES = Some(vec![row(1, 0), row(2, 1)]);
    let channel = |tcb, pml4, domain| spawn_hosts::PumpChannel { tcb, pml4, shared_va: 0x3000,
        physical_domain: Some(domain) };
    let source = hosted_provider_call_source(&channel(2, 9, 5), 7);
    assert!(source.target_exact.is_none());
    let translate = |va, bytes| source.source_windows.iter().flatten()
        .find_map(|window| window.component_to_exec(va, bytes));
    assert_eq!(translate(0x41_1ff8, 8), Some(0x83_1ff8), "the worker's stack");
    assert_eq!(translate(0x40_0000, 8), None, "another worker's stack");
    assert_eq!(translate(0x60_0010, 4), Some(0x90_0010), "the worker's bank");
    assert_eq!(translate(0x60_1ffc, 4), Some(0x90_1ffc), "the worker's argument page");
    assert_eq!(translate(0x60_1ffd, 4), None);
    for stranger in [channel(3, 9, 5), channel(2, 8, 5), channel(2, 9, 4)] {
        assert!(hosted_provider_call_source(&stranger, 7).source_windows.iter().all(Option::is_none));
    }
    assert!(hosted_provider_call_source(&channel(2, 9, 5), 6).source_windows.iter().all(Option::is_none));
} }
"#;
