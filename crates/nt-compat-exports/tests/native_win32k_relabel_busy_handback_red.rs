//! #612: a native Call keeps its original wire tag after root normalizes the syscall arm.
//!
//! The exact CALLS row and Reply still name the original `NT` seL4 Call, while the root's
//! mutable message tag is relabeled as UnknownSyscall for dispatch. A busy-page handback
//! must recognize only that exact transform, not another admission or changed message.

use std::process::Command;

const TICKET: &str = include_str!("../../nt-user-host/src/win32k_busy_handback.rs");
const NATIVE: &str = include_str!("../../../components/ntos-executive/src/executor/native_call.rs");

fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).expect("native busy ticket matcher");
    let open = start + source[start..].find('{').expect("function body");
    let mut depth = 0usize;
    for (offset, byte) in source.as_bytes()[open..].iter().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 { return &source[start..=open + offset]; }
            }
            _ => {}
        }
    }
    panic!("unterminated native busy ticket matcher")
}

#[test]
fn native_busy_ticket_recognizes_only_its_normalized_root_message() {
    assert!(NATIVE.contains("lp.msg.mi = (2u64 << 12) | (lp.msg.mi & 0x7F);"),
        "native ingress must still retain the observed root tag transform");
    let matcher = function(TICKET, "    pub fn matches(")
        .replace("HandoffKey<R>", "Key");
    let fixture = SUPPORT.replace("/* MATCHER */", &matcher);
    let directory = std::env::temp_dir().join(format!(
        "nt-win32k-native-relabel-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let input = directory.join("native_relabel.rs");
    let binary = directory.join("native_relabel_tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native relabel fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native relabel regression:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}

const SUPPORT: &str = r#"
mod nt_syscall_abi { pub const NT_NATIVE_SYSCALL_LABEL: u64 = 0x4e54; }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Binding { badge: u64, tcb: u64, generation: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Admission { executor: u64, reply: u64, sequence: u64 }
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Key { binding: Binding, admission: Admission }
impl Key { fn binding(self) -> Binding { self.binding } }
struct ReceivedMessage { badge: u64, info: u64, service_number: u64 }
impl ReceivedMessage {
    fn badge(&self) -> u64 { self.badge }
    fn info(&self) -> u64 { self.info }
    fn word(&self, index: usize) -> Option<u64> {
        (index == 0).then_some(self.service_number)
    }
}
struct Win32kBusyTicket { key: Key, info: u64, service_number: u64 }
impl Win32kBusyTicket {
    /* MATCHER */
}

const NATIVE_LABEL: u64 = 0x4e54;
const SSN: u64 = 0x1035;
const WIRE_INFO: u64 = (NATIVE_LABEL << 12) | 19;
const NORMALIZED_INFO: u64 = (2 << 12) | 19;
const BINDING: Binding = Binding { badge: 47, tcb: 420753, generation: 21 };
const ADMISSION: Admission = Admission { executor: 420753, reply: 80644, sequence: 2131969 };
const KEY: Key = Key { binding: BINDING, admission: ADMISSION };
fn ticket() -> Win32kBusyTicket {
    Win32kBusyTicket { key: KEY, info: WIRE_INFO, service_number: SSN }
}
fn row() -> ReceivedMessage {
    ReceivedMessage { badge: BINDING.badge, info: WIRE_INFO, service_number: SSN }
}

#[test]
fn exact_native_wire_call_survives_root_relabel() {
    assert!(ticket().matches(NORMALIZED_INFO, SSN, KEY, &row()),
        "root label 2 is the exact normalization of the retained native Call tag");
}

#[test]
fn changed_normalized_tag_or_service_number_is_refused() {
    assert!(!ticket().matches(NORMALIZED_INFO + 1, SSN, KEY, &row()));
    assert!(!ticket().matches(NORMALIZED_INFO, SSN + 1, KEY, &row()));
    assert!(!ticket().matches((3 << 12) | 19, SSN, KEY, &row()));
}

#[test]
fn changed_reply_or_admission_is_refused() {
    let changed_reply = Key { admission: Admission { reply: ADMISSION.reply + 1, ..ADMISSION }, ..KEY };
    assert!(!ticket().matches(NORMALIZED_INFO, SSN, changed_reply, &row()));
    let changed_sequence = Key { admission: Admission { sequence: ADMISSION.sequence + 1, ..ADMISSION }, ..KEY };
    assert!(!ticket().matches(NORMALIZED_INFO, SSN, changed_sequence, &row()));
}

#[test]
fn changed_retained_wire_message_is_refused() {
    let changed_info = ReceivedMessage { info: WIRE_INFO + 1, ..row() };
    assert!(!ticket().matches(NORMALIZED_INFO, SSN, KEY, &changed_info));
    let changed_badge = ReceivedMessage { badge: BINDING.badge + 1, ..row() };
    assert!(!ticket().matches(NORMALIZED_INFO, SSN, KEY, &changed_badge));
}
"#;
