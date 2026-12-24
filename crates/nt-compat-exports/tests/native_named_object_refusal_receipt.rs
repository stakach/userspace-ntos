//! A refused named-object capture or symbolic-link create names its site (#731).
//!
//! SMSS's `NUL => \Device\Null` create failed with STATUS_OBJECT_NAME_INVALID while its Call
//! was admitted under a parked AddDevice turn, and none of the 0xC0000033 returns said which
//! check refused. Compile the production receipt module against a recording console, and pin
//! that every refusal of both paths goes through it.

use std::process::Command;

const RECEIPT: &str =
    include_str!("../../../components/ntos-executive/src/exec_named_object_refusal.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const SYMLINK: &str =
    include_str!("../../../components/ntos-executive/src/exec_named_symbolic_links.rs");
const DISPATCH: &str =
    include_str!("../../../components/ntos-executive/src/executor/syscall_nt.rs");

struct FixtureDirectory(std::path::PathBuf);

impl Drop for FixtureDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let tail = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    tail.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

fn run_fixture(name: &str, source: String) {
    let directory = FixtureDirectory(std::env::temp_dir().join(format!(
        "nt-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    )));
    std::fs::create_dir(&directory.0).unwrap();
    let input = directory.0.join("fixture.rs");
    let binary = directory.0.join("fixture-tests");
    std::fs::write(&input, source).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input)
        .arg("-o")
        .arg(&binary)
        .output()
        .unwrap();
    assert!(compiled.status.success(), "{name} fixture compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let run = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    assert!(run.status.success(), "{name} regression:\n{}{}",
        String::from_utf8_lossy(&run.stdout), String::from_utf8_lossy(&run.stderr));
}

const STUBS: &str = r#"
mod nt_syscall_abi {
    pub struct NativeSyscallRequest { pub info: u64, pub words: Vec<u64> }
    impl NativeSyscallRequest {
        pub fn wire_info(&self) -> u64 { self.info }
        pub fn length(&self) -> usize { self.words.len() }
        pub fn word(&self, index: usize) -> Option<u64> { self.words.get(index).copied() }
    }
}
thread_local! { static CONSOLE: std::cell::RefCell<String> = Default::default(); }
fn print_str(bytes: &[u8]) {
    CONSOLE.with(|console| console.borrow_mut().push_str(std::str::from_utf8(bytes).unwrap()));
}
fn print_u64(value: u64) { print_str(value.to_string().as_bytes()); }
fn take_console() -> String { CONSOLE.with(|console| std::mem::take(&mut *console.borrow_mut())) }
"#;

const CASES: &str = r#"
#[cfg(test)]
mod cases {
    use super::*;

    fn dispatch(ssn: u64, oa: u64, target: u64) {
        let request = nt_syscall_abi::NativeSyscallRequest {
            info: 0x2000_0006, words: vec![ssn, 0x1, 0x18, 0xf000f, oa, target],
        };
        record_dispatch(DispatchWitness {
            source: ArgumentSource::NativeRequest,
            tid: 24,
            badge: 0x40,
            message: [0x5000_0006, ssn, 0x1, 0x18, 0xf000f],
            request: Some(&request),
            arguments: &[0x18, 0xf000f, oa, target],
            add_device_turn: true,
            queued_turn: false,
        });
    }

    #[test]
    fn a_symlink_refusal_names_its_site_and_the_dispatched_call() {
        take_console();
        dispatch(0xbe, 0x1000_0040, 0x1000_0080);
        let status = symlink_create_refused(Refusal {
            root: 0x2c, target_length: 11, name_length: 3,
            ..Refusal::new(b"target-unit", 0xC000_0033, 0)
        });
        assert_eq!(status, 0xC000_0033, "the receipt returns the refused status unchanged");
        let line = take_console();
        for field in [
            "[symlink-create-refused] site=target-unit ",
            "status=0x00000000c0000033",
            " pi=0 tid=24 ",
            "oa-root=0x000000000000002c",
            "name-len/max/buffer=3/0/",
            "target-len=11 bad-unit=0xffffffffffffffff",
            "under-turn=add-device",
            "source=native-request",
            "msg-mi/m0..m3=0x0000000050000006/0x00000000000000be/",
            "wire-info/len=0x0000000020000006/6",
            "wire=0x00000000000000be/0x0000000000000001/0x0000000000000018/0x00000000000f000f/0x0000000010000040/0x0000000010000080",
            "args=0x0000000000000018/0x00000000000f000f/0x0000000010000040/0x0000000010000080",
        ] {
            assert!(line.contains(field), "missing {field:?} in {line:?}");
        }
        assert!(line.ends_with('\n') && line.matches('\n').count() == 1);
    }

    // Named to run last (one test thread runs them in name order): it spends both caps.
    #[test]
    fn z_a_capture_refusal_has_its_own_receipt_and_both_are_bounded() {
        take_console();
        dispatch(0xbe, 0x1000_0040, 0x1000_0080);
        for _ in 0..40 {
            named_object_capture_refused(Refusal::new(b"name-shape", 0xC000_0033, 0));
        }
        let lines = take_console();
        // The registers case printed one capture receipt before this one.
        assert_eq!(lines.matches("[named-object-capture-refused] site=name-shape ").count(), 15);
        assert!(!lines.contains("[symlink-create-refused]"));
        for _ in 0..40 {
            symlink_create_refused(Refusal::new(b"path-absent", 0xC000_0033, 0));
        }
        // The first case printed one symlink receipt before this one.
        assert_eq!(take_console().matches("[symlink-create-refused]").count(), 15);
    }

    #[test]
    fn a_registers_call_has_no_wire_words() {
        take_console();
        record_dispatch(DispatchWitness {
            source: ArgumentSource::Registers, tid: 7, badge: 0, message: [0; 5],
            request: None, arguments: &[1, 2], add_device_turn: false, queued_turn: false,
        });
        named_object_capture_refused(Refusal::new(b"oa-length", 0xC000_000D, 3));
        let line = take_console();
        assert!(line.starts_with("[named-object-capture-refused] site=oa-length "), "{line}");
        assert!(line.contains("under-turn=none source=registers"), "{line}");
        assert!(line.contains("wire-info/len=0x0000000000000000/18446744073709551615"), "{line}");
    }
}
"#;

#[test]
fn production_receipts_name_the_site_and_the_dispatched_wire_words() {
    let module = RECEIPT.replace("use super::*;", "");
    run_fixture("named-object-refusal", format!("{module}\n{STUBS}\n{CASES}"));
}

/// No 0xC0000033 return of either path is silent, and each site has its own name.
#[test]
fn every_name_invalid_refusal_goes_through_a_named_receipt() {
    let capture = between(HANDLER, "unsafe fn capture_named_object_attributes(",
        "        Ok(CapturedNamedObjectAttributes {\n            root,");
    let create = between(SYMLINK, "pub(super) unsafe fn nt_create_symbolic_link_object(",
        "\n    }\n}\n");
    for (name, body) in [("capture", capture), ("create", create)] {
        for silent in ["return Err(STATUS_OBJECT_NAME_INVALID)", "return nt_fs::STATUS_OBJECT_NAME_INVALID",
            "return 0xC000_0033", "return Err(STATUS_INVALID_PARAMETER)", "return 0xC000_0024",
            "return 0xC000_0035"]
        {
            assert!(!body.contains(silent), "{name} still has a silent `{silent}`");
        }
    }
    let capture_sites = ["oa-null", "oa-length", "name-shape", "name-unit", "name-component"];
    for site in capture_sites {
        assert_eq!(capture.matches(&format!("b\"{site}\"")).count(), 1, "capture site {site}");
    }
    assert_eq!(capture.matches("named_object_capture_refused(").count(), capture_sites.len());
    for site in ["target-shape", "target-unit", "path-absent", "root-path", "absolute-name",
        "absolute-utf8", "target-utf8", "attributes", "admission", "security", "canonical-create",
        "publish"]
    {
        assert_eq!(create.matches(&format!("refuse!(b\"{site}\"")).count(), 1, "create site {site}");
    }
}

/// The witness is the Call about to dispatch: recorded once, after its arguments are final
/// and before the handler's per-call context is refreshed.
#[test]
fn the_dispatch_witness_records_the_final_arguments() {
    assert_eq!(DISPATCH.matches("record_dispatch(DispatchWitness {").count(), 1);
    let (before, after) = DISPATCH.split_once("record_dispatch(DispatchWitness {").unwrap();
    assert!(before.contains("argv[i] = u64::from_le_bytes(bytes);"),
        "every argument source is final before the witness");
    let witness = after.split_once("});").unwrap().0;
    assert!(witness.contains("request: native_ingress_request.as_ref()"));
    assert!(witness.contains("arguments: &argv[..n.min(4)]"));
    assert!(after.contains("nt_handler.post_action = ExecPostAction::None;"));
}
