//! Carry the authenticated native Call's wire envelope through keyed wait/release parking.
//!
//! The native adapter deliberately relabels its mutable dispatch frame. Execute that exact
//! relabel, syscall prelude capture/construction, both production tail argument pairs, and
//! the retained-Call envelope comparison. A dispatch-frame label is not wire identity.

use std::process::Command;

const NATIVE: &str = include_str!("../../../components/ntos-executive/src/executor/native_call.rs");
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const TAIL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_tail.rs");
const ABI: &str = include_str!("../../nt-syscall-abi/src/lib.rs");
const ENVELOPE: &str = include_str!("../../nt-hosted-runtime/src/start_thread_call_timing.rs");

fn block<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let end = start + source[start..].find("\n}").expect("item boundary") + 2;
    &source[start..end]
}

fn statement<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let end = start + source[start..].find(';').expect("statement boundary") + 1;
    &source[start..end]
}

fn park_envelope_arguments(hook: &str) -> (&'static str, &'static str) {
    let (_, tail) = TAIL.split_once(hook).expect("production keyed park hook");
    let (arguments, _) = tail.split_once("\n        ) {").expect("park argument boundary");
    let mut arguments = arguments.lines().rev().filter_map(|line| {
        let value = line.trim().trim_end_matches(',');
        (!value.is_empty()).then_some(value)
    });
    let ssn = arguments.next().expect("park SSN argument");
    let info = arguments.next().expect("park info argument");
    (info, ssn)
}

#[test]
fn keyed_park_uses_the_original_native_call_envelope_on_both_sides() {
    let mut fixture = String::from("mod nt_syscall_abi {\n");
    for declaration in [
        "pub const LIBERNT_FULL_EXPORT_SSN_BASE:",
        "pub const NT_NATIVE_SYSCALL_LABEL:",
        "pub const NT_NATIVE_SYSCALL_PREFIX_WORDS:",
        "pub const NT_NATIVE_REQUEST_WORDS:",
        "pub const MAX_STUB_ARGS:",
    ] {
        fixture.push_str(statement(ABI, declaration));
        fixture.push('\n');
    }
    for declaration in [
        "pub const fn native_syscall_request_len(",
        "pub const fn native_syscall_message_info(",
        "pub const fn normalize_external_raw_ssn(",
        "pub struct NativeSyscallRequest {",
        "impl NativeSyscallRequest {",
    ] {
        fixture.push_str(block(ABI, declaration));
        fixture.push('\n');
    }
    fixture.push_str("}\n");
    fixture.push_str("#[derive(Clone, Copy)]\n");
    fixture.push_str(block(ENVELOPE, "pub struct StartCallEnvelope {"));
    fixture.push('\n');
    fixture.push_str(block(ENVELOPE, "impl StartCallEnvelope {"));
    fixture.push('\n');

    // Compile the actual retained syscall fields and initializer. The unrelated fields use
    // inert values; they do not participate in the physical Call envelope.
    fixture.push_str(SUPPORT);
    fixture.push_str(&block(SYSCALL, "pub(super) struct Syscall {").replace("pub(super) ", ""));
    fixture.push_str("\nfn capture_park_envelope(native_call_transport: bool, raw: u64, release: bool) -> StartCallEnvelope {\n");
    fixture.push_str(PRELUDE);
    fixture.push_str("if native_call_transport {\n");
    fixture.push_str(statement(NATIVE, "lp.msg.mi = (2u64 << 12)"));
    fixture.push_str("\n}\n");
    fixture.push_str(statement(SYSCALL, "let raw_external_ssn ="));
    fixture.push('\n');
    fixture.push_str(statement(SYSCALL, "lp.msg.m0 = nt_syscall_abi::normalize_external_raw_ssn"));
    fixture.push('\n');
    fixture.push_str(statement(SYSCALL, "let wire_info = if native_call_transport"));
    fixture.push('\n');
    fixture.push_str(statement(SYSCALL, "let call = Syscall {"));
    fixture.push('\n');

    let (release_info, release_ssn) = park_envelope_arguments("else if keyed_release_wait_park(");
    let (wait_info, wait_ssn) = park_envelope_arguments("else if keyed_wait_park(");
    fixture.push_str(&format!(
        "if release {{ StartCallEnvelope::new({release_info}, {release_ssn}) }} \
         else {{ StartCallEnvelope::new({wait_info}, {wait_ssn}) }}\n}}\n"
    ));
    fixture.push_str(CASES);

    let directory = std::env::temp_dir().join(format!(
        "nt-keyed-wire-envelope-{}", std::process::id()
    ));
    std::fs::create_dir_all(&directory).unwrap();
    struct Remove(std::path::PathBuf);
    impl Drop for Remove {
        fn drop(&mut self) { let _ = std::fs::remove_dir_all(&self.0); }
    }
    let _remove = Remove(directory.clone());
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "keyed envelope fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let ran = Command::new(&binary).args(["--test-threads=1"]).output().unwrap();
    assert!(ran.status.success(), "keyed envelope fixture:\n{}{}",
        String::from_utf8_lossy(&ran.stdout), String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r#"
type SyscallReplyContext = u64;
mod nt_user_host { pub mod syscall_caller { pub type SyscallCaller = u64; } }
mod nt_syscall { pub type NativeServiceEntry = u64; }
struct Message { mi: u64, m0: u64 }
struct LoopState { msg: Message }
struct Event { native_ingress_request: Option<nt_syscall_abi::NativeSyscallRequest> }
"#;

const PRELUDE: &str = r#"
    let info = if native_call_transport { nt_syscall_abi::native_syscall_message_info(4) }
        else { (2u64 << 12) | 4 };
    let ev = Event { native_ingress_request:
        nt_syscall_abi::NativeSyscallRequest::capture(info, [raw, 29, 0, 0], |_| 0) };
    let mut lp = LoopState { msg: Message { mi: info, m0: raw } };
    let (resume_ip, sp, flags, syscall_reply_context, current_tid, caller) = (0, 0, 0, 0, 19, 0);
    let lsa_logon_trace_seq = None;
    let table_entry = None;
"#;

const CASES: &str = r#"
fn assert_native(raw: u64, release: bool) {
    let retained_info = nt_syscall_abi::native_syscall_message_info(4);
    let captured = capture_park_envelope(true, raw, release);
    assert!(captured.matches_retained(retained_info, raw),
        "park must retain the original native wire label and SSN");
    assert!(!captured.matches_retained((2u64 << 12) | 6, raw),
        "the synthetic dispatch label is not the retained native Call");
    assert!(!captured.matches_retained(retained_info, raw + 1),
        "a changed raw SSN cannot name the retained Call");
}
#[test]
fn release_park_retains_original_native_envelope() { assert_native(291, true); }
#[test]
fn wait_park_retains_original_native_envelope() { assert_native(292, false); }
#[test]
fn unknown_syscall_control_keeps_unmodified_wire_label() {
    for (raw, release) in [(291, true), (292, false)] {
        let captured = capture_park_envelope(false, raw, release);
        assert!(captured.matches_retained((2u64 << 12) | 4, raw));
    }
}
#[test]
fn prelude_identity_is_raw_even_when_external_dispatch_normalizes_ssn() {
    // Exercise the shared prelude's envelope propagation with a mapped external SSN.
    // This is a transport control; 0x16c is not a keyed-event service.
    let raw = 0x16c;
    let normalized = nt_syscall_abi::normalize_external_raw_ssn(raw, false);
    assert_ne!(raw, normalized);
    let captured = capture_park_envelope(false, raw, false);
    assert!(captured.matches_retained((2u64 << 12) | 4, raw));
    assert!(!captured.matches_retained((2u64 << 12) | 4, normalized));
}
"#;
