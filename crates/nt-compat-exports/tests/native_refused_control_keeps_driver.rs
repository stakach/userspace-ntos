//! #1212: a driver whose lane is busy, or that refused a call before it was entered, has done
//! nothing wrong. It must stay loaded and usable, and nothing may be recorded about the call.

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const CLASS: &str =
    include_str!("../../../components/ntos-executive/src/hosted_reverse_class_projection.rs");

fn item<'a>(source: &'a str, declaration: &str) -> &'a str {
    let at = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    &source[at..at + source[at..].find("\n}\n").expect("end of item") + 3]
}

fn before(source: &str, first: &str, second: &str) {
    let first_at = source.find(first).unwrap_or_else(|| panic!("missing {first}"));
    assert!(first_at < source.find(second).unwrap(), "{first} must come before {second}");
}

#[test]
fn a_busy_driver_is_asked_before_anything_is_recorded() {
    before(item(LAUNCH, "unsafe fn begin_driver_unload_inner("),
        "driver_primary_busy(index)", "request_driver_unload_records(");
    let configure = item(CLASS, "pub(super) unsafe fn dispatch_configure(");
    before(configure, "driver_primary_busy(index)", "begin_configure(id)");
}

#[test]
fn a_configure_that_never_entered_leaves_the_port_driver_ready() {
    let source = format!("{SUPPORT}\n{}\n{}\n{CASES}",
        item(CLASS, "pub(super) struct ConfigureFinish {"), item(CLASS, "impl ConfigureFinish {"))
        .replace("pub(super)", "pub");
    let directory = std::env::temp_dir().join(format!("nt-refused-control-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"]).arg(&input).arg("-o").arg(&binary)
        .output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).arg("--test-threads=1").output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

const SUPPORT: &str = r##"
#![allow(static_mut_refs)]
use std::ptr::read_volatile;
const SH_REQ_INFO: u64 = 0;
pub mod nt_status {
    #[derive(Clone, Copy, Debug, PartialEq)] pub struct NtStatus(pub i32);
    impl NtStatus {
        pub const UNSUCCESSFUL: Self = Self(-1);
        pub const INVALID_DEVICE_REQUEST: Self = Self(-2);
    }
}
pub mod spawn_hosts {
    pub struct PumpResult { pub completed: bool, pub refused_before_entry: bool, pub status: i32 }
}
#[derive(Debug, PartialEq)] pub struct PreparedReverseClassProjection;
static mut FAILED: Vec<usize> = Vec::new();
static mut BLOCKED: Vec<u64> = Vec::new();
unsafe fn register_instance_ready(index: usize, ready: bool) { assert!(!ready); FAILED.push(index); }
unsafe fn block_uncertain(id: u64) { BLOCKED.push(id); }
unsafe fn complete_configure(_: u64, _: u64)
    -> Result<PreparedReverseClassProjection, nt_status::NtStatus>
{ Ok(PreparedReverseClassProjection) }
"##;

const CASES: &str = r##"
unsafe fn run(completed: bool, refused_before_entry: bool, status: i32)
    -> Result<PreparedReverseClassProjection, nt_status::NtStatus>
{
    FAILED.clear(); BLOCKED.clear();
    let bank = [9u64];
    ConfigureFinish { id: 3, index: 7, sh: bank.as_ptr() as u64, port_do: 9 }
        .after(crate::spawn_hosts::PumpResult { completed, refused_before_entry, status })
}
#[test]
fn only_a_call_that_entered_can_fail_the_port_driver() { unsafe {
    assert_eq!(run(false, true, -77), Err(nt_status::NtStatus(-77)));
    assert!(FAILED.is_empty(), "the port driver was never called");
    // The aliases were published for this call and may not be used again.
    assert_eq!(BLOCKED, [3]);
    assert_eq!(run(false, false, 0), Err(nt_status::NtStatus::UNSUCCESSFUL));
    assert_eq!((FAILED.as_slice(), BLOCKED.as_slice()), (&[7][..], &[3][..]));
    assert!(run(true, false, 0).is_ok() && BLOCKED.is_empty());
} }
"##;
