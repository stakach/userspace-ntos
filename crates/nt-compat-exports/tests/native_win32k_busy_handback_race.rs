//! The exact page-reservation refusal is the handback reason. Reobserving a singleton page
//! after a competing dispatch parks can make a valid, still-unexecuted Call look unowned.

use std::process::Command;

const HOSTED: &str = include_str!("../../../components/ntos-executive/src/component_ingress_hosted.rs");

fn native_busy_gate() -> &'static str {
    let owner = HOSTED.find("unsafe fn defer_hosted_delivery_inner(")
        .expect("native root handback owner");
    let source = &HOSTED[owner..];
    let start = source.find("let busy_win32k = ").expect("native busy handback decision");
    let end = source[start..].find(';').expect("decision terminator") + start + 1;
    &source[start..end]
}

#[test]
fn exact_busy_refusal_survives_page_holder_turnover_before_handback() {
    let fixture = format!("{}\n{}", SUPPORT.replace(
        "/* NATIVE_BUSY_GATE */", native_busy_gate()), CASES);
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-handback-race-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("handback.rs");
    let binary = directory.join("handback_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native handback fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native handback decision regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
use std::sync::atomic::{AtomicBool, Ordering};
static PAGE_BUSY_NOW: AtomicBool = AtomicBool::new(false);

mod service_sec_image {
    pub fn component_shared_publication_is_busy() -> bool {
        super::PAGE_BUSY_NOW.load(super::Ordering::SeqCst)
    }
}

#[derive(Clone, Copy)]
struct Message { info: u64, service: u64 }
impl Message {
    fn info(self) -> u64 { self.info }
    fn word(self, index: usize) -> Option<u64> { (index == 0).then_some(self.service) }
}
#[derive(Clone, Copy)]
struct Call { message: Message }
impl Call { fn message(self) -> Message { self.message } }
#[derive(Clone, Copy)]
struct Row { call: Option<Call> }
fn is_win32k_native_call(info: u64, service: u64) -> bool {
    info == 0x61 && service == 0x1002
}
fn is_win32k_preentry_call(info: u64, service: u64) -> bool {
    is_win32k_native_call(info, service)
}
static mut CALLS: Vec<Option<Row>> = Vec::new();
unsafe fn busy_gate(win32k: Option<()>) -> bool {
    let index = 0usize;
    /* NATIVE_BUSY_GATE */
    busy_win32k
}
"#;

const CASES: &str = r#"
#[test]
fn page_park_between_refusal_and_handback_keeps_exact_unexecuted_call() {
    unsafe { *core::ptr::addr_of_mut!(CALLS) = vec![Some(Row {
        call: Some(Call { message: Message { info: 0x61, service: 0x1002 } }),
    })]; }
    // The caller has just received NotTop from the exact page authority and retained the
    // original Call/Reply. A foreign holder parks before the handback owner reobserves it.
    PAGE_BUSY_NOW.store(false, Ordering::SeqCst);
    assert!(unsafe { busy_gate(Some(())) },
        "a later Ready observation cannot revoke exact Busy handback");
}

#[test]
fn non_win32k_row_does_not_gain_busy_handback() {
    unsafe { *core::ptr::addr_of_mut!(CALLS) = vec![Some(Row {
        call: Some(Call { message: Message { info: 0x61, service: 0x55 } }),
    })]; }
    PAGE_BUSY_NOW.store(false, Ordering::SeqCst);
    assert!(!unsafe { busy_gate(Some(())) },
        "a ticket cannot turn a non-win32k row into an eligible handback");
}
"#;
