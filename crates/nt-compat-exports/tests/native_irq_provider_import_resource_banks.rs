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
    let banks = block(export, "let provider_shared =", "let Some(marshal_window)");
    let bind = block(export, "guard.bind_projection_shared(", ")?;");
    let project = block(export, "project_provider_resource_state(", ") {");
    // The effect's actual body confirms which supplied bank/CNode is used. No
    // fixture writes to these synthetic addresses or claims a device lease.
    let effect = block(DRIVER, "unsafe fn project_provider_resource_state(", "fn provider_export_result_success(");
    assert!(effect.contains("copy_hosted_io_port_caps_to_cnode(provider_cnode, state)"));
    assert!(effect.contains("write_hosted_resource_state_projection(provider_shared, state, false)"));
    assert!(effect.contains("copy_provider_mmio_mapping_state(provider_shared, dependent_shared)"));
    assert!(effect.contains("project_provider_dma_state(binding, dependent_shared, provider_shared)"));

    let fixture = format!(
        "{SUPPORT}\nfn projected(dependent_channel: &Channel, provider_inst: Instance, reentrant: Option<Selection>) -> (u64, u64, u64, u64) {{\n\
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
    let banks = projected(&SOURCE.channel, TARGET_INSTANCE, None);
    assert_eq!(banks, (TARGET.shared_va, SOURCE.shared_va, TARGET.shared_va, TARGET.cnode),
        "device context, source bank, target bank and target CNode must belong to the authenticated IRQ lanes");
}

#[test]
fn ordinary_export_keeps_primary_resource_banks() {
    assert_eq!(projected(&SOURCE.channel, TARGET_INSTANCE, None),
        (TARGET_INSTANCE.exec_shared_va, SOURCE.channel.shared_va, TARGET_INSTANCE.exec_shared_va, TARGET_INSTANCE.cnode));
}

#[test]
fn ordinary_worker_export_keeps_selected_provider_bank() {
    let worker = Selection { executive_shared: 0x5000, cnode: 6 };
    assert_eq!(projected(&SOURCE.channel, TARGET_INSTANCE, Some(worker)),
        (worker.executive_shared, SOURCE.channel.shared_va, worker.executive_shared, worker.cnode));
}
"#;
