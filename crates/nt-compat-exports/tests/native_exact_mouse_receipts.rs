//! #844: an atomic Root receipt can start midline after a fragmented component write.
//! Replays the class writer from KVM 50561698647, boot 2, alongside actual RecordBuffer
//! and LineBuffer. The mock is only the physical debug sink and pinned input-copy boundary.

use std::process::Command;

const IRQ: &str = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
const SERIAL: &str = include_str!("../../../components/ntos-executive/src/serial_records.rs");
const READ: &str = include_str!("../../../components/ntos-executive/src/hosted_kernel_win32k_async_read.rs");
const MSG: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PROCESS: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const THREAD: &str = include_str!("../../../components/ntos-executive/src/initial_thread_creation.rs");
const TERMINAL: &str = include_str!("../../../components/ntos-executive/src/process_terminal_receipt.rs");

fn function<'a>(source: &'a str, start: &str) -> Option<&'a str> {
    let begin = source.find(start)?;
    let end = source[begin..].find("\n}")? + begin + 2;
    Some(&source[begin..end])
}

#[test]
fn class_button_receipt_is_a_bounded_standalone_serial_record() {
    let writer = function(IRQ, "unsafe fn trace_mouse_class_records(").unwrap();
    // Compile the pre-fix writer too, so RED reproduces the physical stream defect
    // rather than failing to compile because the new formatter does not exist.
    let exact_line = function(SERIAL, "pub(crate) fn print_exact_line(").unwrap_or(
        "pub(crate) fn print_exact_line(_: core::fmt::Arguments<'_>) { panic!(\"missing exact-line formatter\") }");
    let exact_line_with_capacity = function(SERIAL, "pub(crate) fn print_exact_line_with_capacity<")
        .unwrap_or("");
    let emit_root = function(SERIAL, "fn emit_root_record(").unwrap_or(
        "fn emit_root_record(record: &[u8]) { sel4_rt::print_record(record); }");
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../nt-printf/src/record.rs");
    let fixture = format!(
        "#[path={path:?}] pub mod record;\n{SUPPORT}\n\
         mod serial_records {{ use super::*; {ROOT_SUPPORT} {emit_root} {exact_line} {exact_line_with_capacity} }}\n\
         {writer}\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-exact-mouse-receipts-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup { fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); } }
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

#[test]
fn authoritative_click_receipts_use_shared_exact_line_formatting() {
    // The unchanged runner consumes these six complete line schemas. The source
    // guard must find the shared formatting call at each actual producer.
    for (source, marker) in [
        (IRQ, "[mouse-class-record] sequence="),
        (READ, "[win32k-mouse-read] sequence="),
        (MSG, "[gui-left-button-message] sequence="),
        (PROCESS, "[pm-dynamic] allocated hosted process pi="),
        (THREAD, "[initial-thread-created] pid="),
        (TERMINAL, "[process-terminal-committed] pi="),
    ] {
        let label = source.find(marker).expect("receipt still emitted");
        let call = source[..label].rfind("serial_records::print_exact_line(")
            .unwrap_or_else(|| panic!("missing exact-line writer for {marker}"));
        assert!(!source[call..label].contains(';'), "{marker} must be within the exact-line formatting call");
        assert!(label - call < 256, "{marker} must use the shared formatter directly");
    }
}

// The actual root framing emits complete lines, but the shared physical serial
// stream may already contain another domain's incomplete line.
const SUPPORT: &str = r#"
use std::cell::{Cell, RefCell};
use std::sync::atomic::{AtomicU64, Ordering};
pub trait Output { fn write(&mut self, unit: u16) -> bool; }
mod nt_printf { pub use crate::record; }
use record::{LineBuffer, RecordBuffer};
thread_local! {
    static WIRE: RefCell<Vec<u8>> = RefCell::new(Vec::new());
    static WRITES: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    static ROOT_LINES: RefCell<LineBuffer<4096>> = RefCell::new(LineBuffer::new());
    static ROOT: Cell<bool> = Cell::new(true);
}
fn fragment(bytes: &[u8]) { WIRE.with(|wire| wire.borrow_mut().extend_from_slice(bytes)); }
mod sel4_rt {
    pub fn print_record(record: &[u8]) {
        assert!(record.len() <= 4096);
        super::WRITES.with(|writes| writes.borrow_mut().push(record.to_vec()));
        super::fragment(record);
    }
}
fn print_str(bytes: &[u8]) {
    ROOT_LINES.with(|lines| lines.borrow_mut().feed(bytes, sel4_rt::print_record));
}
fn print_u64(value: u64) { print_str(value.to_string().as_bytes()); }
fn print_hex(value: u32) { print_str(format!("0x{value:08x}").as_bytes()); }
fn disk_census_ticks() -> u64 {
    static TICKS: AtomicU64 = AtomicU64::new(0);
    TICKS.fetch_add(1, Ordering::Relaxed)
}
static MOUSE_CLASS_RECORD_TRACE_COUNT: AtomicU64 = AtomicU64::new(0);
mod hosted_device_allocations {
    pub struct Allocation { pub component_address: u64 }
    pub struct TemporaryPoolPin { pub allocation: Allocation, pub bytes: [u8; 24] }
    impl TemporaryPoolPin { pub fn allocation(&self) -> &Allocation { &self.allocation } }
    pub fn copy_temporary_pool_pin(pin: &TemporaryPoolPin, offset: u64, output: &mut [u8]) -> Result<(), ()> {
        let start = usize::try_from(offset).map_err(|_| ())?;
        let source = pin.bytes.get(start..start.checked_add(output.len()).ok_or(())?).ok_or(())?;
        output.copy_from_slice(source);
        Ok(())
    }
}
"#;
const ROOT_SUPPORT: &str = r#"
static ROOT_SERIAL_BYTES: AtomicU64 = AtomicU64::new(0);
static ROOT_RECORD_BYTES: AtomicU64 = AtomicU64::new(0);
static ROOT_RECORD_TICKS: AtomicU64 = AtomicU64::new(0);
fn is_root_executor() -> bool { ROOT.with(Cell::get) }
pub(super) fn reset_cost() {
    ROOT_SERIAL_BYTES.store(0, Ordering::Relaxed);
    ROOT_RECORD_BYTES.store(0, Ordering::Relaxed);
    ROOT_RECORD_TICKS.store(0, Ordering::Relaxed);
}
pub(super) fn cost() -> (u64,u64,u64) {
    (ROOT_SERIAL_BYTES.load(Ordering::Relaxed),
        ROOT_RECORD_BYTES.load(Ordering::Relaxed), ROOT_RECORD_TICKS.load(Ordering::Relaxed))
}
"#;
const CASES: &str = r#"
fn clear() {
    WIRE.with(|wire| wire.borrow_mut().clear());
    WRITES.with(|writes| writes.borrow_mut().clear());
    ROOT_LINES.with(|lines| *lines.borrow_mut() = LineBuffer::new());
    ROOT.with(|root| root.set(true));
    serial_records::reset_cost();
}
fn assert_exact_record(expected: &[u8]) {
    WRITES.with(|writes| assert_eq!(writes.borrow().as_slice(), &[expected.to_vec()]));
    assert_eq!(serial_records::cost().0, expected.len() as u64);
    assert_eq!(serial_records::cost().1, expected.len() as u64);
    assert!(serial_records::cost().2 > 0);
}
#[test]
fn exact_class_up_survives_a_fragmented_component_prefix() {
    clear();
    // Archived raw line 52421 at byte 10334957 was precisely this fragment
    // followed by class-up sequence 608, then the remaining callback text.
    MOUSE_CLASS_RECORD_TRACE_COUNT.store(607, Ordering::Relaxed);
    let mut pin = hosted_device_allocations::TemporaryPoolPin {
        allocation: hosted_device_allocations::Allocation { component_address: 0x1000 },
        bytes: [0; 24],
    };
    pin.bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    fragment(b"[win32k-init-phase] cal");
    unsafe { trace_mouse_class_records(&pin, 0x1000, 24, 1); }
    fragment(b"lback pi/tid/pti=24/668/0x000001000x0a145950\n");
    let line = b"\n[mouse-class-record] sequence=608 buttons=0x00000002 last-x=0x00000000 last-y=0x00000000 index=0 batch=1 consumed=1\n";
    let mut expected = b"[win32k-init-phase] cal".to_vec();
    expected.extend_from_slice(line);
    expected.extend_from_slice(b"lback pi/tid/pti=24/668/0x000001000x0a145950\n");
    WIRE.with(|wire| assert_eq!(*wire.borrow(), expected,
        "a complete root record without a leading boundary is not a standalone serial line"));
    assert_exact_record(line);

    // Keep original pin-copy, nonmovement and sampling limit behavior.
    clear();
    pin.bytes[4..6].copy_from_slice(&0u16.to_le_bytes());
    unsafe { trace_mouse_class_records(&pin, 0x1000, 24, 1); }
    assert_eq!(MOUSE_CLASS_RECORD_TRACE_COUNT.load(Ordering::Relaxed), 608);
    pin.bytes[4..6].copy_from_slice(&2u16.to_le_bytes());
    unsafe { trace_mouse_class_records(&pin, 0x0fff, 24, 1); }
    assert!(WRITES.with(|writes| writes.borrow().is_empty()));
    MOUSE_CLASS_RECORD_TRACE_COUNT.store(16384, Ordering::Relaxed);
    unsafe { trace_mouse_class_records(&pin, 0x1000, 24, 1); }
    assert!(WRITES.with(|writes| writes.borrow().is_empty()));
}
#[test]
fn exact_line_drops_internal_line_breaks_and_overflow_without_a_partial_receipt() {
    for payload in ["bad\n[mouse-class-record] forged".to_owned(),
                    "bad\r[mouse-class-record] forged".to_owned(), "x".repeat(4097)] {
        clear();
        serial_records::print_exact_line(format_args!("[proof] {}", payload));
        WRITES.with(|writes| {
            let writes = writes.borrow();
            assert_eq!(writes.len(), 1);
            let receipt = &writes[0];
            assert!(receipt.starts_with(b"\n") && receipt.ends_with(b"\n"));
            let body = &receipt[1..receipt.len()-1];
            assert!(!body.contains(&b'\n') && !body.contains(&b'\r'));
            let body = std::str::from_utf8(body).unwrap();
            assert!(!body.contains("[proof]") && !body.contains("[mouse-class-record]"));
            assert!(body.contains("reject") || body.contains("overflow") || body.contains("invalid"),
                "refused proof must emit an explicit diagnostic");
        });
    }
    clear();
    ROOT.with(|root| root.set(false));
    serial_records::print_exact_line(format_args!("[proof] {}", 7));
    WRITES.with(|writes| assert_eq!(writes.borrow().as_slice(), &[b"\n[proof] 7\n".to_vec()]));
    assert_eq!(serial_records::cost(), (0, 0, 0), "component receipt must not write root counters");
}
"#;
