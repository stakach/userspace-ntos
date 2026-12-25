//! A boot driver may open and close a file inside DriverEntry, before the runtime handler
//! exists. The gate and the runner are compiled from the executive with stub owners and driven
//! with no handler registered (#81).

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn item(marker: &str) -> &'static str {
    let start = SERVICE.find(marker).unwrap_or_else(|| panic!("missing {marker}"));
    let end = SERVICE[start..].find("\n}\n").expect("item end") + 3;
    &SERVICE[start..start + end]
}

/// Every `path::name(` the slices call, as a stub that reports what the scenario sets.
const SUPPORT: &str = r#"
use core::sync::atomic::{AtomicU64, Ordering};
static SERVICE_DELAY_DRAIN_HANDLER: AtomicU64 = AtomicU64::new(0);
static mut READY: &str = "";
static mut RAN: Vec<&'static str> = Vec::new();
unsafe fn ready(name: &str) -> bool { READY == name }
unsafe fn run(name: &'static str) -> bool {
    assert_eq!(READY, name, "only ready work may be entered");
    RAN.push(name); READY = ""; true
}
unsafe fn redrive_nested_hosted_input_pass(
    _: &mut Option<nt_component_suspension::NestedChildRedrive>,
) -> bool { false }
fn nested_runner<R: Into<nt_component_suspension::NestedChildRedrive>>(
    pass: &mut Option<nt_component_suspension::NestedChildRedrive>, ready: bool,
    redrive: impl FnOnce() -> R,
) -> bool {
    if !ready { return false; }
    let outcome = redrive().into();
    *pass = nt_component_suspension::fold_nested_child_redrive(*pass, outcome);
    outcome == nt_component_suspension::NestedChildRedrive::Progressed
}
mod nt_component_suspension {
    #[derive(Clone, Copy, PartialEq, Debug)]
    pub enum NestedChildRedrive { Progressed, Uncertain }
    impl From<bool> for NestedChildRedrive {
        fn from(done: bool) -> Self { if done { Self::Progressed } else { Self::Uncertain } }
    }
    pub fn fold_nested_child_redrive(
        _: Option<NestedChildRedrive>, next: NestedChildRedrive,
    ) -> Option<NestedChildRedrive> { Some(next) }
}
mod driver_launch {
    pub fn nested_hosted_start_fdo_ready() -> bool { false }
    pub fn nested_hosted_connect_forward_ready() -> bool { false }
    pub fn nested_hosted_hook_forward_ready() -> bool { false }
    pub unsafe fn nested_hosted_driver_create_ready() -> bool { crate::ready("create") }
    pub unsafe fn redrive_nested_hosted_driver_create() -> bool { crate::run("create") }
    pub unsafe fn nested_hosted_kernel_file_read_query_ready() -> bool { crate::ready("query") }
    pub unsafe fn redrive_nested_hosted_kernel_file_read_query() -> bool { crate::run("query") }
    pub unsafe fn nested_hosted_driver_zw_file_ready() -> bool { crate::ready("control") }
    pub unsafe fn redrive_nested_hosted_driver_zw_file() -> bool { crate::run("control") }
    pub fn nested_hosted_file_lifecycle_work_ready() -> bool { unsafe { crate::ready("lifecycle") } }
    pub fn redrive_nested_hosted_file_lifecycle_work() -> bool { unsafe { crate::run("lifecycle") } }
}
mod hosted_routed_file_close_work {
    pub unsafe fn nested_work_ready() -> bool { crate::ready("close") }
    pub unsafe fn redrive_nested_ready() -> bool { crate::run("close") }
}
mod provider_section_broker {
    pub unsafe fn bootstrap_capture_ready() -> bool { crate::ready("section") }
    pub unsafe fn redrive_nested_ready(_: *mut ()) -> bool { crate::run("section") }
}
"#;

const SCENARIO: &str = r#"
fn main() { unsafe {
    assert!(!nested_hosted_file_work_ready());
    assert_eq!(redrive_nested_hosted_file_work(), (None, false));
    for work in ["create", "query", "control", "lifecycle", "close", "section"] {
        READY = work;
        assert!(nested_hosted_file_work_ready(), "{work} work must open the gate without a handler");
        let (_, progressed) = redrive_nested_hosted_file_work();
        assert!(progressed, "{work} work must run without a handler");
        assert_eq!(core::mem::take(&mut *core::ptr::addr_of_mut!(RAN)), [work]);
        assert!(!nested_hosted_file_work_ready());
    }
} }
"#;

/// The part of a two-phase function that runs while the bootstrap stores own its state. What
/// follows needs the live handler.
fn bootstrap_phase(source: &str, branch: &str) -> String {
    let start = source.find(branch).unwrap_or_else(|| panic!("missing {branch}"));
    let end = start + source[start..].find("\n    }\n").expect("bootstrap branch end") + 7;
    format!("{}\n    unreachable!(\"the scenario registers no handler\")\n}}\n", &source[..end])
}

#[test]
fn file_work_of_a_driver_entry_runs_before_the_runtime_handler_exists() {
    let gate = bootstrap_phase(item("pub(crate) unsafe fn nested_hosted_file_work_ready()"),
        "if SERVICE_DELAY_DRAIN_HANDLER.load(Ordering::Acquire) == 0 {");
    let runner = bootstrap_phase(item("pub(crate) unsafe fn redrive_nested_hosted_file_work()"),
        "if handler.is_null() {");
    let runner = runner.replace("ExecNtHandler", "()");
    let directory = std::env::temp_dir().join(format!("ntos-bootstrap-file-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let source = directory.join("scenario.rs");
    std::fs::write(&source,
        format!("#![allow(warnings)]\n{SUPPORT}\n{gate}\n{runner}\n{SCENARIO}")).unwrap();
    let binary = directory.join("scenario");
    let built = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", source.to_str().unwrap(), "-o", binary.to_str().unwrap()])
        .output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    let run = std::process::Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(run.status.success(), "{}", String::from_utf8_lossy(&run.stderr));
}
