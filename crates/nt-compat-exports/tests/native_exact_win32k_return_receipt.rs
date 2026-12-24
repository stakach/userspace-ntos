//! #779: an independent mouse-class record split an Explorer terminal receipt.

use std::process::Command;

const WIN32K: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SERIAL: &str = include_str!("../../../components/ntos-executive/src/serial_records.rs");
const SEL4: &str = include_str!("../../../rust-micro/crates/sel4-rt/src/lib.rs");
const CALLBACK: &str = include_str!("../../nt-user-callback/src/lib.rs");
const RETURN: &str = include_str!("../../nt-user-callback/src/retained_handler_return.rs");

fn item<'a>(source: &'a str, declaration: &str) -> Option<&'a str> {
    let begin = source.find(declaration)?;
    let end = source[begin..].find("\n}")? + begin + 2;
    Some(&source[begin..end])
}

#[test]
fn text_extent_terminal_writer_preserves_exact_serial_evidence() {
    let trace = item(WIN32K, "unsafe fn trace_selected_win32k_return(").unwrap()
        .replace("let sh = WIN32K_SHARED_VADDR;", "let sh = fixture_shared_va();");
    let words = WIN32K.lines().find(|line| line.starts_with("struct Win32kReturnWords<'a>"))
        .unwrap_or("");
    let display = item(WIN32K, "impl core::fmt::Display for Win32kReturnWords<'_>").unwrap_or("");
    let writer = ["pub fn print_str(", "fn emit_root_record(", "pub(crate) fn print_exact_line(",
                  "pub(crate) fn print_exact_line_with_capacity<", "pub fn debug_put_char(",
                  "pub(crate) fn is_root_executor("]
        .iter().filter_map(|declaration| item(SERIAL, declaration))
        .collect::<Vec<_>>().join("\n")
        .replace("(crate::IPCBUF_VADDR as usize + ANCHOR_OFFSET) as *const usize",
                 "crate::fixture_anchor()");
    let legacy_hex64 = item(WIN32K, "fn print_win32k_hex64(").unwrap_or("");
    let legacy_hex = item(ROOT, "fn print_hex(v: u32)").unwrap();
    let component_print = item(SEL4, "pub fn print_str(s: &[u8])").unwrap();
    let callback_header = item(CALLBACK, "pub struct CallbackHeader {").unwrap();
    let page_identity = item(RETURN, "pub struct ProviderPageIdentity {").unwrap();
    let record_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-printf/src/record.rs");
    let fixture = format!(
        "#[path={record_path:?}] pub mod record;\n{SUPPORT}\n\
         mod nt_user_callback {{ #[repr(C)] {callback_header} \
             #[repr(C)] pub struct CallbackFrame {{ pub header: CallbackHeader }} \
             #[derive(Clone, Copy)] {page_identity} }}\n\
         mod serial_records {{ use super::*; {writer} }}\n\
         mod sel4_rt {{ use super::*; {component_print} {PHYSICAL_SINK} }}\n\
         {legacy_hex} {legacy_hex64} {words} {display} {trace}\n{CASES}");

    let directory = std::env::temp_dir().join(format!("nt-exact-win32k-return-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _cleanup = Cleanup(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "fixture compile:\n{}", String::from_utf8_lossy(&compiled.stderr));
    let tested = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(tested.status.success(), "fixture results:\n{}{}",
        String::from_utf8_lossy(&tested.stdout), String::from_utf8_lossy(&tested.stderr));
}

const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell, UnsafeCell};
use std::ptr::{read_volatile, write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
pub trait Output { fn write(&mut self, unit: u16) -> bool; }
mod nt_printf { pub use crate::record; }
use record::LineBuffer;
use serial_records::{debug_put_char, print_str};

static READY: AtomicBool = AtomicBool::new(true);
static ROOT_SERIAL_BYTES: AtomicU64 = AtomicU64::new(0);
static ROOT_RECORD_BYTES: AtomicU64 = AtomicU64::new(0);
static ROOT_RECORD_TICKS: AtomicU64 = AtomicU64::new(0);
static NTUSER_RETURN_TRACES: AtomicU64 = AtomicU64::new(0);
static DPI_RETURN_TRACES: AtomicU64 = AtomicU64::new(0);
const SSN_NT_USER_INITIALIZE_REAL: u64 = 0x125a;
const SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT: u64 = 0x12ee;
const SSN_NT_GDI_GET_TEXT_EXTENT_EX_W: u64 = 0x11d9;
const SH_USER_CALLBACK: u64 = 0x200;
const SH_REQ_SSN: u64 = 0x50;
const SH_REQ_KIND: u64 = 0x80;
const SH_REQ_CLIENT_PI: u64 = 0x148;
const SH_REQ_THREAD_ID: u64 = 0x168;

// KVM 51470612360, reboot serial lines 47796–47798.
const SPLIT_AT: &[u8] = b" terminal-pi/pid/gen/tid/badge/do";
const MOUSE: &str = "[mouse-class-record] sequence=338 buttons=0x00000000 last-x=0xffffffc0 last-y=0x00000030 index=0 batch=1 consumed=1";

#[derive(Default)]
struct Wire {
    bytes: Vec<u8>,
    writes: Vec<Vec<u8>>,
    schedule_mouse: bool,
}
impl Wire {
    fn mouse(&mut self) {
        self.schedule_mouse = false;
        self.bytes.push(b'\n');
        self.bytes.extend_from_slice(MOUSE.as_bytes());
        self.bytes.push(b'\n');
    }
}

#[derive(Clone, Copy)]
struct ProviderDomain { domain: u64, generation: u64 }
thread_local! {
    static SHARED: UnsafeCell<[u64; 80]> = const { UnsafeCell::new([0; 80]) };
    static ANCHOR: Cell<usize> = const { Cell::new(0) };
    static ROOT_LINES: UnsafeCell<LineBuffer<4096>> = const { UnsafeCell::new(LineBuffer::new()) };
    static DOMAIN: Cell<Option<ProviderDomain>> = const { Cell::new(None) };
    static WIRE: RefCell<Wire> = RefCell::new(Wire::default());
}
fn fixture_shared_va() -> u64 { SHARED.with(|value| value.get() as u64) }
fn fixture_anchor() -> *const usize { ANCHOR.with(Cell::as_ptr) }
fn registered_provider_wait_domain() -> Option<ProviderDomain> { DOMAIN.with(Cell::get) }
fn disk_census_ticks() -> u64 {
    static TICKS: AtomicU64 = AtomicU64::new(0);
    TICKS.fetch_add(1, Ordering::Relaxed)
}
fn set_metadata(current: [u64; 8]) {
    let [dispatch, ssn, pi, tid, badge, kind, domain, generation] = current;
    let sh = fixture_shared_va();
    unsafe {
        let mut header: nt_user_callback::CallbackHeader = std::mem::zeroed();
        header.dispatch_id = dispatch;
        header.client_badge = badge;
        write((sh + SH_USER_CALLBACK) as *mut nt_user_callback::CallbackFrame,
              nt_user_callback::CallbackFrame { header });
        write((sh + SH_REQ_SSN) as *mut u64, ssn);
        write((sh + SH_REQ_CLIENT_PI) as *mut u64, pi);
        write((sh + SH_REQ_THREAD_ID) as *mut u64, tid);
        write((sh + SH_REQ_KIND) as *mut u64, kind);
    }
    DOMAIN.with(|value| value.set(Some(ProviderDomain { domain, generation })));
}
"#;

const PHYSICAL_SINK: &str = r#"
pub fn debug_put_char(byte: u8) {
    WIRE.with(|wire| {
        let mut wire = wire.borrow_mut();
        wire.bytes.push(byte);
        if wire.schedule_mouse && wire.bytes.ends_with(SPLIT_AT) {
            wire.mouse();
        }
    });
}
pub fn print_record(record: &[u8]) {
    assert!(record.len() <= 4096);
    WIRE.with(|wire| {
        let mut wire = wire.borrow_mut();
        // The same competing writer can arrive, but only between physical writes.
        if wire.schedule_mouse && record.windows(SPLIT_AT.len()).any(|part| part == SPLIT_AT) {
            wire.mouse();
        }
        wire.writes.push(record.to_vec());
        wire.bytes.extend_from_slice(record);
    });
}
"#;

const CASES: &str = r#"
fn owner(words: [u64; 7], dispatch_id: u64, ssn: u64) -> nt_user_callback::ProviderPageIdentity {
    let [pi, process_id, process_generation, thread_id, client_badge, provider_domain,
        provider_generation] = words;
    nt_user_callback::ProviderPageIdentity { dispatch_id, ssn, client_pi: pi as u32,
        process_id, process_generation, thread_id, client_badge, provider_domain, provider_generation }
}
fn expected(label: &str, summary: [u64; 7], original: [u64; 7], terminal: [u64; 7],
            current: [u64; 8]) -> String {
    use std::fmt::Write;
    let mut text = format!("{label} phase=terminal");
    for (fields, values) in [
        (" dispatch/ssn/result/owner/handler/terminal/published=", summary.as_slice()),
        (" original-pi/pid/gen/tid/badge/domain/gen=", original.as_slice()),
        (" terminal-pi/pid/gen/tid/badge/domain/gen=", terminal.as_slice()),
        (" current-id/ssn/pi/tid/badge/kind/domain/gen=", current.as_slice()),
    ] {
        text.push_str(fields);
        for &value in values {
            write!(text, "/0x{:08x}0x{:08x}", (value >> 32) as u32, value as u32).unwrap();
        }
    }
    text
}

#[test]
fn captured_explorer_receipt_survives_competing_mouse_class_record() {
    let ssn = SSN_NT_GDI_GET_TEXT_EXTENT_EX_W;
    let original = [0x10, 0x28c, 0x15, 0x2ac, 0x3fa, 1, 1];
    let current = [0x4bd0, ssn, 0x10, 0x2ac, 0x3fa, 0x8000_0000_0000_0000, 1, 1];
    let owner = owner(original, current[0], ssn);
    set_metadata(current);
    WIRE.with(|wire| wire.borrow_mut().schedule_mouse = true);
    unsafe { trace_selected_win32k_return(b"terminal", ssn, current[0], 1,
                                           Some(owner), true, Some(owner), true); }
    let line = expected("[text-extent-return]", [current[0], ssn, 1, 1, 1, 1, 1],
                        original, original, current);
    WIRE.with(|wire| {
        let wire = wire.borrow();
        assert!(!wire.schedule_mouse, "the captured competing writer must run");
        let text = std::str::from_utf8(&wire.bytes).unwrap();
        assert_eq!(text.lines().filter(|value| *value == MOUSE).count(), 1);
        let receipts: Vec<_> = text.lines().filter(|value| value.starts_with("[text-extent-return]")).collect();
        assert_eq!(receipts, [line.as_str()], "the terminal receipt must retain all fields on one line");
        assert_eq!(wire.writes.as_slice(), &[format!("\n{line}\n").into_bytes()]);
    });
}

#[test]
fn full_width_return_schema_fits_in_one_physical_record() {
    let ssn = SSN_NT_USER_GET_THREAD_DPI_AWARENESS_CONTEXT;
    let original = [u32::MAX as u64, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX];
    let current = [u64::MAX, ssn, u32::MAX as u64, u64::MAX, u64::MAX, u64::MAX, u64::MAX, u64::MAX];
    let owner = owner(original, current[0], ssn);
    set_metadata(current);
    ROOT_LINES.with(|lines| ANCHOR.with(|anchor| anchor.set(lines.get() as usize)));
    unsafe { trace_selected_win32k_return(b"terminal", ssn, current[0], u64::MAX,
                                           Some(owner), true, Some(owner), true); }
    let line = expected("[dpi-awareness-return]", [current[0], ssn, u64::MAX, 1, 1, 1, 1],
                        original, original, current);
    assert!(line.len() > 512 && line.len() + 2 <= 1024);
    WIRE.with(|wire| {
        let wire = wire.borrow();
        assert_eq!(wire.writes.len(), 1);
        let text = std::str::from_utf8(&wire.writes[0]).unwrap();
        assert_eq!(text.lines().filter(|value| !value.is_empty()).collect::<Vec<_>>(), [line.as_str()]);
    });
}
"#;
