//! Exercise the unchanged native NtDisplayString service arm against caller memory.
//! A mapped image's .data can be valid without already having a recorded resident frame.

use std::process::Command;

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");

fn display_arm() -> &'static str {
    let (_, tail) = HANDLER
        .split_once("NativeService::NtDisplayString =>")
        .expect("native NtDisplayString service arm");
    let (arm, _) = tail
        .split_once("NativeService::NtQueryDebugFilterState =>")
        .expect("next native service arm");
    let expression = arm.trim().trim_end_matches(',').trim();
    syn::parse_str::<syn::Expr>(expression).expect("complete native NtDisplayString expression");
    expression
}

fn display_capture_source() -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../components/ntos-executive/src/exec_display_string.rs"),
    )
    .expect("native display-string capture helper source")
}

#[test]
fn display_string_faults_in_image_data_and_rejects_unreadable_buffer() {
    let fixture = format!(
        "{}\nmod native {{ {}\nimpl ExecNtHandler {{ pub(super) fn display(&mut self, address: u64) -> u32 {{ let args = [address]; {} }} }} }}\n{}",
        MOCKS,
        display_capture_source(),
        display_arm(),
        CASES,
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-native-display-string-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(
        compiled.status.success(),
        "native NtDisplayString fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr)
    );
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(
        result.status.success(),
        "native NtDisplayString regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

#[test]
fn display_string_capture_uses_exact_faulting_process_reader() {
    let arm = display_arm();
    assert!(!arm.contains("smss_read_ustr("), "resident-only capture loses mapped image data");
    assert!(arm.contains("capture_display_string("), "display must use checked capture");
    let source = display_capture_source();
    let (_, capture) = source
        .split_once("fn capture_display_string(")
        .expect("native display-string capture helper");
    assert!(
        capture.contains("process_memory_read_status("),
        "capture must fault in the exact caller mapping and preserve read failures"
    );
    assert!(!capture.contains("smss_read_ustr("));
    assert!(!capture.contains("smss_copyin("));
    assert!(!capture.contains("xas_read("));
}

const MOCKS: &str = r#"
extern crate alloc;
use std::collections::BTreeMap;
use std::sync::Mutex;
const STATUS_ACCESS_VIOLATION: u32 = 0xc000_0005;
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;
const STATUS_INSUFFICIENT_RESOURCES: u32 = 0xc000_009a;
static OUTPUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());
fn print_str(bytes: &[u8]) { OUTPUT.lock().unwrap().extend_from_slice(bytes); }
fn debug_put_char(byte: u8) { OUTPUT.lock().unwrap().push(byte); }
// This is the production path's resident-only failure for an untouched .data page.
unsafe fn smss_read_ustr(_: u64) -> Vec<u16> { Vec::new() }
struct ExecNtHandler { pi: usize, bytes: BTreeMap<u64, u8>, faulted_pages: Vec<u64> }
impl ExecNtHandler {
    fn new() -> Self { Self { pi: 29, bytes: BTreeMap::new(), faulted_pages: Vec::new() } }
    fn capture_process_identity(&self, pi: usize) -> Option<u64> {
        assert_eq!(pi, self.pi);
        Some(0x581)
    }
    fn put(&mut self, address: u64, bytes: &[u8]) {
        for (offset, byte) in bytes.iter().enumerate() {
            self.bytes.insert(address + offset as u64, *byte);
        }
    }
    fn put_string(&mut self, descriptor: u64, buffer: u64, text: &[u16]) {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&(text.len() as u16 * 2).to_le_bytes());
        bytes[2..4].copy_from_slice(&(text.len() as u16 * 2).to_le_bytes());
        bytes[8..16].copy_from_slice(&buffer.to_le_bytes());
        self.put(descriptor, &bytes);
        let payload: Vec<_> = text.iter().flat_map(|word| word.to_le_bytes()).collect();
        self.put(buffer, &payload);
    }
    fn process_memory_read_status(&mut self, pi: usize, address: u64,
        output: &mut [u8]) -> Result<(), u32> {
        assert_eq!(pi, self.pi);
        if address & !0xfff == 0x140003000 {
            self.faulted_pages.push(address & !0xfff);
        }
        for (offset, slot) in output.iter_mut().enumerate() {
            *slot = *self.bytes.get(&(address + offset as u64))
                .ok_or(STATUS_ACCESS_VIOLATION)?;
        }
        Ok(())
    }
}
"#;

const CASES: &str = r#"
#[test]
fn untouched_pe_data_is_displayed_after_exact_page_capture() {
    OUTPUT.lock().unwrap().clear();
    let mut handler = ExecNtHandler::new();
    handler.put_string(0x7000, 0x140003000,
        &"[processor-probe] call\n".encode_utf16().collect::<Vec<_>>());
    assert_eq!(handler.display(0x7000), 0);
    assert_eq!(&*OUTPUT.lock().unwrap(), b"[smss] [processor-probe] call\n\n");
    assert_eq!(handler.faulted_pages, [0x140003000]);
}

#[test]
fn unreadable_nonempty_buffer_returns_access_violation_without_blank_line() {
    OUTPUT.lock().unwrap().clear();
    let mut handler = ExecNtHandler::new();
    let mut descriptor = [0u8; 16];
    descriptor[..2].copy_from_slice(&2u16.to_le_bytes());
    descriptor[2..4].copy_from_slice(&2u16.to_le_bytes());
    descriptor[8..16].copy_from_slice(&0xdead_0000u64.to_le_bytes());
    handler.put(0x7000, &descriptor);
    assert_eq!(handler.display(0x7000), STATUS_ACCESS_VIOLATION);
    assert!(OUTPUT.lock().unwrap().is_empty());
}

#[test]
fn genuine_empty_or_null_buffer_is_success_without_payload_read() {
    for (length, buffer) in [(0u16, 0xdead_0000u64), (2, 0)] {
        OUTPUT.lock().unwrap().clear();
        let mut handler = ExecNtHandler::new();
        let mut descriptor = [0u8; 16];
        descriptor[..2].copy_from_slice(&length.to_le_bytes());
        descriptor[2..4].copy_from_slice(&length.to_le_bytes());
        descriptor[8..16].copy_from_slice(&buffer.to_le_bytes());
        handler.put(0x7000, &descriptor);
        assert_eq!(handler.display(0x7000), 0);
        assert_eq!(&*OUTPUT.lock().unwrap(), b"[smss] \n");
        assert!(handler.faulted_pages.is_empty());
    }
}
"#;
