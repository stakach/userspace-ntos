//! #1169: a driver's METHOD_BUFFERED control may name a File. The mount manager asks every new
//! volume for its name that way, with the File it opened on the volume. Such a control took the
//! route of the redirector's path query, which refuses every other control.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const CAPTURE: &str =
    include_str!("../../../components/ntos-executive/src/hosted_buffered_control_capture.rs");
const WORK: &str =
    include_str!("../../../components/ntos-executive/src/hosted_device_forward_work.rs");

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[at..at + source[at..].find("\n}\n").expect("end of item") + 3]
}

#[test]
fn a_buffered_control_never_takes_the_path_query_route() {
    let call = item(LAUNCH, "unsafe fn s_iof_call_driver_with_entry(");
    let projected = call.find("ForwardProjectionCaller::for_major(").unwrap();
    let buffered = call.find("is_buffered_device_control(major, next)")
        .expect("no route for a buffered control to a projected device");
    assert!(buffered < projected);
    assert!(call[buffered..projected].contains("forward_hosted_buffered_control("));

    let source = format!("{SUPPORT}\n{}\n{CASES}", item(LAUNCH, "unsafe fn is_buffered_device_control("));
    let directory = std::env::temp_dir().join(format!("nt-buffered-file-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
}

/// The File is held like the target device: from the capture to the release, and checked again
/// before the lower driver is entered.
#[test]
fn the_named_file_is_owned_for_the_whole_request() {
    let capture = item(CAPTURE, "pub(super) unsafe fn capture(");
    assert!(capture.contains("hosted_consumer_file_objects::capture_source_file("));
    assert!(!capture.contains("stack.file_object.0 != 0\n"), "a File is no reason to refuse");
    let before = CAPTURE.split_once("unsafe fn validate_before_entry(").unwrap().1;
    assert!(before[..before.find("\n    }\n").unwrap()]
        .contains("stack.file_object.0 != self.file_address"));
    let release = CAPTURE.split_once("pub(super) fn release(").unwrap().1;
    assert!(release[..release.find("\n    }\n").unwrap()].contains("self.file = None"));
    assert!(WORK.contains("file_id: self.source.file_id()"));
    // A completion is recognised by the same File, or the caller would wait for ever.
    assert!(WORK.contains(
        "completed_device_irp_exact(irp.raw(), self.source.major(), self.source.file_id())"));
    assert!(item(LAUNCH, "pub(crate) unsafe fn completed_device_irp_exact(")
        .contains("completion.file_id != expected_file"));
}

const SUPPORT: &str = r##"
use std::ptr::read_unaligned;
const IRP_MJ_DEVICE_CONTROL: u64 = 0x0e;
mod nt_io_abi { pub mod ioctl { pub const METHOD_BUFFERED: u32 = 0;
    pub fn method(code: u32) -> u32 { code & 3 } } }
mod nt_kernel_abi {
    #[derive(Clone, Copy)] pub struct Control { pub io_control_code: u32 }
    #[derive(Clone, Copy)] pub struct IoStackLocation(pub Control);
    impl IoStackLocation { pub fn device_io_control(&self) -> Control { self.0 } }
}
"##;

const CASES: &str = r##"
#[test]
fn only_method_buffered_device_controls_match() { unsafe {
    let at = |code| Box::leak(Box::new(nt_kernel_abi::IoStackLocation(
        nt_kernel_abi::Control { io_control_code: code }))) as *const _ as u64;
    assert!(is_buffered_device_control(0x0e, at(0x004d_0008))); // QUERY_DEVICE_NAME
    assert!(!is_buffered_device_control(0x0e, at(0x0014_018f))); // REDIR_QUERY_PATH, neither
    assert!(!is_buffered_device_control(0x03, at(0x004d_0008)));
} }
"##;
