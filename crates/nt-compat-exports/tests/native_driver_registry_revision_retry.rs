//! #1293: a driver's registry change is repeated when another writer changed SYSTEM first.

const WORK: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_work.rs");
const RETRY: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_retry.rs");
const PROVIDER: &str = include_str!("../../../components/ntos-executive/src/registry_mutation_provider.rs");
const POLICY: &str = include_str!("../../../components/ntos-executive/src/driver_registry_policy.rs");
const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const INTERFACE: &str = include_str!("../../../components/ntos-executive/src/hosted_driver_interface_registry.rs");
const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let indent = source[..start].rsplit('\n').next().unwrap();
    let indent = &indent[..indent.len() - indent.trim_start().len()];
    let end = source[start..].find(&format!("\n{indent}}}\n")).expect("function end");
    &source[start..start + end]
}

#[test]
fn a_stale_begin_is_repeated_for_driver_creates_and_values() {
    let advance = body(WORK, "unsafe fn advance(");
    let rebase = &advance[advance.find("retry::revalidate_revision(").expect("one shared rebase")..];
    assert!(rebase.contains("retry_acknowledged_revision_at_path("));
    assert!(advance.contains("work.caller.rebases_by_key()"));
    let rule = body(WORK, "fn rebases_by_key(");
    assert!(rule.contains("admission.device_write_mount().is_some()"));
    let device = body(PROVIDER, "fn device_write_mount(");
    assert!(device.contains("Self::InterfaceRegister(value) => Some("),
        "an interface registration has its own check of the live device");
    assert!(device.contains("Self::Create(_) | Self::Existing(_) => None"));
    let check = body(RETRY, "unsafe fn revalidate_revision(");
    for admission in ["ProviderAdmission::Create(", "ProviderAdmission::Existing("] {
        assert!(check.contains(admission), "missing {admission}");
    }
    assert!(check.contains("query_leased_system_hive_key_at_exact_mount("),
        "the exact leased key must still answer under the same mount");
}

#[test]
fn a_create_does_not_refuse_a_newer_generation_before_it_asks() {
    assert!(!body(POLICY, "unsafe fn create_registry_path(").contains("0xc000_0059"));
}

#[test]
fn a_key_created_by_the_other_writer_is_opened() {
    let finish = body(PROVIDER, "pub(super) unsafe fn finish(");
    assert!(finish.contains("registry_create_status("));
    for (source, call) in [
        (LAUNCH, "extern \"win64\" fn s_zw_create_key("),
        (INTERFACE, "pub(super) extern \"win64\" fn open("),
        (WIN32K, "extern \"win64\" fn s_zw_create_key("),
    ] {
        assert!(body(source, call).contains("request_registry_create("), "{call}");
    }
}
