//! #477: an IRQ provider import projects resources into the authenticated lane's
//! private bank and CNode. Execute the existing native bank selection and effect
//! arguments with independent primary/private banks; replace only the effect sink.
//!
//! This is a bank-selection regression, not a simulated nested DMA lifecycle.

use std::process::Command;

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");

fn block<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let begin = source.find(start).unwrap_or_else(|| panic!("missing {start}"));
    let end = source[begin..].find(end).unwrap_or_else(|| panic!("missing {end}"));
    &source[begin..begin + end]
}

#[test]
fn native_provider_import_projects_exact_irq_resource_bank() {
    // Tie the extracted selection to the real native call path. This returning
    // adapter cannot select an ordinary worker: IRQ authority already selected
    // the target lane and its private marshal window before entering it.
    let import = block(IRQ, "unsafe fn provider_import_service(", "unsafe fn provider_callback_service(");
    assert!(import.contains("provider_import_authority(source_lane, command, dpc_dispatch_grant)"));
    assert!(import.contains("target_marshal_window(source_lane, target, service.depth)"));
    assert!(import.contains("service_hosted_provider_export_returning("));
    assert!(import.contains("&source_lane.channel"));
    let returning = block(DRIVER, "unsafe fn service_hosted_provider_export_returning<F>(", "/// How a provider-export service ended");
    assert!(returning.contains("marshal_window_source, false, false,"));

    let export = block(DRIVER, "unsafe fn service_hosted_provider_export_with_dispatch<F>(", "/// A provider export whose dispatch always returns in place");
    let banks = block(export, "let (dependent_shared, provider_shared, provider_cnode) =", "let Some(marshal_window)");
    assert!(import.contains("self.provider_import_resource_binding(source_lane, command)"));
    assert!(import.contains("self.lane(target.lane_index)"));
    assert!(import.contains("source_shared: source_lane.shared_va"));
    assert!(import.contains("target_shared: selected_target.shared_va"));
    assert!(import.contains("target_cnode: selected_target.cnode"));
    assert!(import.contains("binding: resource_binding"));
    let authority = block(IRQ, "unsafe fn provider_import_resource_binding(", "unsafe fn provider_import_service(");
    assert!(authority.contains("self.has_dpc_dispatch_grant(source, command.grant)"));
    assert!(authority.contains("hosted_dpc_binding_for_resource(resource, source.projection_instance)"));
    assert!(authority.contains("connection_for_service(source, command)"));
    assert!(authority.contains("source.projection_instance, source.shared_va"));
    assert!(!authority.contains("current_hosted_device_dispatch_binding("));
    let binding = block(export, "let dependent_binding = match irq_resources", "let mut marshal_state");
    assert!(binding.contains("Some(resources) => match resources.binding"));
    assert!(binding.contains("hosted_device_binding_by_device_id(binding.device_id)"));
    assert!(binding.contains("hosted_resource_binding_by_device_id(binding.device_id)"));
    assert!(binding.contains("guard.bind_projection_shared(dependent_shared)"));
    let target_guard = block(export, "let _device_dispatch_context =", "if let Some(binding) = dependent_binding {\n        if let Err(status) = project_provider_resource_state(");
    let bind = block(target_guard, "guard.bind_projection_shared(", ")?;");
    assert!(bind.contains("provider_shared"));
    let worker = block(export, "let needs_worker = if irq_resources.is_some()", "let reentrant =");
    let ordinary = worker.find("} else {").unwrap();
    assert!(worker[..ordinary].contains("dxg_callback"));
    assert!(!worker[..ordinary].contains("primary_route("));
    assert!(worker[ordinary..].contains("hosted_provider_export_needs_worker(dxg_callback, primary_admits)"));
    let resolve = block(DRIVER, "unsafe fn resolve_provider_export_dependent(", "unsafe fn service_hosted_provider_export_with_dispatch<F>(");
    assert!(export.contains("resolve_provider_export_dependent(dependent_channel, irq_resources)"));
    let live = block(IRQ, "pub(super) unsafe fn provider_export_resources_live(", "unsafe fn provider_callback_authority(");
    assert!(live.contains("lane.channel.ingress_route == source_channel.ingress_route"));
    assert!(live.contains("lane.channel.reply_cap == source_channel.reply_cap"));
    let project = block(export, "project_provider_resource_state(", ") {");
    // The effect's actual body confirms which supplied bank/CNode is used. No
    // fixture writes to these synthetic addresses or claims a device lease.
    let effect = block(DRIVER, "unsafe fn project_provider_resource_state(", "fn provider_export_result_success(");
    assert!(effect.contains("copy_hosted_io_port_caps_to_cnode(provider_cnode, state)"));
    assert!(effect.contains("write_hosted_resource_state_projection(provider_shared, state, false)"));
    assert!(effect.contains("copy_provider_mmio_mapping_state(provider_shared, dependent_shared)"));
    assert!(effect.contains("project_provider_dma_state(binding, dependent_shared, provider_shared)"));

    let fixture = format!(
        "{SUPPORT}\n{resolve}\nfn projected(dependent_channel: &Channel, provider_inst: Instance, reentrant: Option<Selection>, irq_resources: Option<Resources>) -> (u64, u64, u64, u64) {{\n\
         {banks}\nlet mut guard = Guard(0); {bind}).unwrap();\nlet binding = ();\nlet (source, target, cnode) = {project}).unwrap();\n(guard.0, source, target, cnode)\n}}\n{CASES}"
    );
    let dir = std::env::temp_dir().join(format!("nt-irq-provider-resource-banks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(dir.clone());
    let input = dir.join("fixture.rs");
    let binary = dir.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let built = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(built.status.success(), "native bank fixture compile:\n{}", String::from_utf8_lossy(&built.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "native bank selection:\n{}{}", String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const SUPPORT: &str = r#"
#[derive(Clone, Copy)] struct Channel { shared_va: u64 }
#[derive(Clone, Copy)] struct Instance { exec_shared_va: u64, cnode: u64 }
#[derive(Clone, Copy)] struct Selection { executive_shared: u64, cnode: u64 }
#[derive(Clone, Copy)] struct IrqLane { channel: Channel, shared_va: u64, cnode: u64 }
#[derive(Clone, Copy)] struct Resources { source_instance: usize, live: bool, source_shared: u64, target_shared: u64, target_cnode: u64 }
type HostedIrqProviderExportResources = Resources;
type DriverInstance = Instance;
mod spawn_hosts { pub(super) type PumpChannel = super::Channel; }
fn instance(index: usize) -> Option<Instance> {
    (index == 1).then_some(Instance { exec_shared_va: SOURCE.channel.shared_va, cnode: 3 })
}
fn instance_by_shared_va(shared: u64) -> Option<(usize, Instance)> {
    instance(1).filter(|inst| inst.exec_shared_va == shared).map(|inst| (1, inst))
}
mod hosted_irq_broker {
    pub fn provider_export_resources_live(resources: super::Resources, _: &super::Channel) -> bool { resources.live }
}
struct Guard(u64);
impl Guard {
    fn bind_projection_shared(&mut self, shared: u64) -> Result<(), ()> { self.0 = shared; Ok(()) }
}
fn project_provider_resource_state(_: (), dependent: u64, provider: u64, cnode: u64) -> Result<(u64,u64,u64), ()> {
    Ok((dependent, provider, cnode))
}
const SOURCE: IrqLane = IrqLane { channel: Channel { shared_va: 0x1000 }, shared_va: 0x2000, cnode: 3 };
const TARGET_INSTANCE: Instance = Instance { exec_shared_va: 0x3000, cnode: 4 };
const TARGET: IrqLane = IrqLane { channel: Channel { shared_va: 0x3000 }, shared_va: 0x4000, cnode: 5 };
"#;

const CASES: &str = r#"
#[test]
fn exact_irq_import_does_not_project_primary_banks() {
    // provider_import_service passes the source's primary-instance channel;
    // its exact target marshal window does not change the bank selection below.
    // The physical IRQ source/target lanes, not the primary instance aliases,
    // own these resources. This checks the actual bank arguments only.
    let resources = Resources { source_instance: 1, live: true, source_shared: SOURCE.shared_va, target_shared: TARGET.shared_va, target_cnode: TARGET.cnode };
    let banks = projected(&SOURCE.channel, TARGET_INSTANCE, None, Some(resources));
    assert_eq!(banks, (TARGET.shared_va, SOURCE.shared_va, TARGET.shared_va, TARGET.cnode),
        "device context, source bank, target bank and target CNode must belong to the authenticated IRQ lanes");
}

#[test]
fn exact_irq_preflight_checks_authenticated_instance_and_primary_alias() {
    let mut resources = Resources { source_instance: 1, live: true, source_shared: SOURCE.shared_va,
        target_shared: TARGET.shared_va, target_cnode: TARGET.cnode };
    unsafe {
        assert_eq!(resolve_provider_export_dependent(&SOURCE.channel, Some(resources)).unwrap().0, 1);
        assert_eq!(resolve_provider_export_dependent(&SOURCE.channel, None).unwrap().0, 1);
        assert!(resolve_provider_export_dependent(&Channel { shared_va: SOURCE.shared_va }, Some(resources)).is_none());
        resources.live = false;
        assert!(resolve_provider_export_dependent(&SOURCE.channel, Some(resources)).is_none());
    }
}

#[test]
fn ordinary_export_keeps_primary_resource_banks() {
    assert_eq!(projected(&SOURCE.channel, TARGET_INSTANCE, None, None),
        (TARGET_INSTANCE.exec_shared_va, SOURCE.channel.shared_va, TARGET_INSTANCE.exec_shared_va, TARGET_INSTANCE.cnode));
}

#[test]
fn ordinary_worker_export_keeps_selected_provider_bank() {
    let worker = Selection { executive_shared: 0x5000, cnode: 6 };
    assert_eq!(projected(&SOURCE.channel, TARGET_INSTANCE, Some(worker), None),
        (worker.executive_shared, SOURCE.channel.shared_va, worker.executive_shared, worker.cnode));
}
"#;
