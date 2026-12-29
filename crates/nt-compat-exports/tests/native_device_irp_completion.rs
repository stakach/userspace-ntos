//! #1367: exFAT flushes its volume, and the flush passes `partmgr` and ends in `disk`. The disk
//! driver completed it, but the lookup of the result knew only some kinds of request, so the
//! forward waited for ever. Runs the production lookup.

use nt_io_manager::source_device_transfer::DeviceTransferKind;

const LAUNCH: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");

#[test]
fn a_forward_recognises_the_completion_of_every_request_it_sends() {
    let start = LAUNCH.find("pub(crate) unsafe fn completed_device_irp_exact(").unwrap();
    let lookup = &LAUNCH[start..][..LAUNCH[start..].find("\n}\n").unwrap() + 3];
    let sent = [
        DeviceTransferKind::Read,
        DeviceTransferKind::Write,
        DeviceTransferKind::Flush,
        DeviceTransferKind::Shutdown,
    ]
    .map(DeviceTransferKind::major);
    let source = format!("{SUPPORT}\n{lookup}\nconst SENT: [u8; 4] = {sent:?};\n{CASES}");
    let directory = std::env::temp_dir().join(format!("nt-device-irp-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let (input, binary) = (directory.join("fixture.rs"), directory.join("fixture"));
    std::fs::write(&input, source).unwrap();
    let compiled = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings", "--extern"])
        .arg(format!("nt_io_abi={}", abi(&directory)))
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "{}", String::from_utf8_lossy(&compiled.stderr));
    let ran = std::process::Command::new(&binary).output().unwrap();
    std::fs::remove_dir_all(&directory).unwrap();
    assert!(ran.status.success(), "{}{}", String::from_utf8_lossy(&ran.stdout),
        String::from_utf8_lossy(&ran.stderr));
}

/// The real major function codes, as a crate of their own.
fn abi(directory: &std::path::Path) -> String {
    let (source, library) = (directory.join("abi.rs"), directory.join("libnt_io_abi.rlib"));
    let major = concat!(env!("CARGO_MANIFEST_DIR"), "/../nt-io-abi/src/major.rs");
    std::fs::write(&source, format!("#[path = {major:?}] pub mod major;")).unwrap();
    let built = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
        .args(["--edition=2021", "--crate-type=rlib", "--crate-name=nt_io_abi", "-Awarnings"])
        .arg(&source).arg("-o").arg(&library).output().unwrap();
    assert!(built.status.success(), "{}", String::from_utf8_lossy(&built.stderr));
    library.to_str().unwrap().into()
}

const SUPPORT: &str = r##"
#[derive(Clone, Copy, PartialEq, Debug)] pub struct FileId(u64);
#[derive(Clone, Copy)] struct Raw(u64);
impl Raw { fn raw(self) -> u64 { self.0 } }
#[derive(Clone, Copy)] struct Client(u64);
#[derive(Clone, Copy)] struct Status(i32);
impl Status { fn raw(self) -> i32 { self.0 } }
#[derive(Clone, Copy)]
struct Completion { client_id: Client, driver_id: Raw, file_id: Option<FileId>, device_id: Raw,
    completion_driver_id: Raw, completion_device_id: Raw, requestor_tid: u64, major: u8,
    status: Status, information: u64 }
#[derive(Debug, PartialEq)]
pub struct HostedCompletedDeviceControlIrp { client_id: u64, driver_id: u64, device_id: u64,
    completion_driver_id: u64, completion_device_id: u64, requestor_tid: u64, major: u8,
    status: u32, information: u64 }
thread_local! { static DONE: std::cell::Cell<Option<Completion>> = const { std::cell::Cell::new(None) }; }
unsafe fn completed_irp_snapshot_exact(irp: u64) -> Option<Completion> { (irp == 7).then(|| DONE.get()).flatten() }
"##;

const CASES: &str = r##"
fn complete(major: u8, file_id: Option<FileId>) {
    DONE.set(Some(Completion { client_id: Client(1), driver_id: Raw(2), file_id, device_id: Raw(3),
        completion_driver_id: Raw(4), completion_device_id: Raw(5), requestor_tid: 6, major,
        status: Status(0xC000_0010u32 as i32), information: 8 }));
}
fn found(irp: u64, major: u8, file: Option<FileId>) -> Option<(u8, u32, u64)> {
    unsafe { completed_device_irp_exact(irp, major, file) }.map(|c| (c.major, c.status, c.information))
}

#[test]
fn every_kind_is_found() {
    use nt_io_abi::major::*;
    for major in SENT.into_iter().chain([IRP_MJ_DEVICE_CONTROL, IRP_MJ_INTERNAL_DEVICE_CONTROL, IRP_MJ_POWER]) {
        complete(major, None);
        assert_eq!(found(7, major, None), Some((major, 0xC000_0010, 8)), "major {major:#x}");
    }
}

#[test]
fn only_the_exact_request_is_found() {
    use nt_io_abi::major::*;
    complete(IRP_MJ_FLUSH_BUFFERS, None);
    assert_eq!(found(8, IRP_MJ_FLUSH_BUFFERS, None), None, "another packet");
    assert_eq!(found(7, IRP_MJ_WRITE, None), None, "another kind");
    assert_eq!(found(7, IRP_MJ_FLUSH_BUFFERS, Some(FileId(1))), None, "another File");
    // The result of a create names the file it opened, which this result has no room for.
    complete(IRP_MJ_CREATE, None);
    assert_eq!(found(7, IRP_MJ_CREATE, None), None);
}
"##;
