//! #1389: after a disc change `cdfs` answers an open with `STATUS_REPARSE` and `IO_REMOUNT`. That
//! is no opened file: nothing may be published, and the open has to be made again.

mod compiled_module;

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CREATE: &str = include_str!("../../../components/ntos-executive/src/exec_file_create.rs");
const WORK: &str =
    include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
const DRIVER: &str =
    include_str!("../../../components/ntos-executive/src/hosted_io_create_file_work.rs");
const COMPLETION: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    let rest = source.split_once(start).unwrap_or_else(|| panic!("missing {start}")).1;
    rest.split_once(end).unwrap_or_else(|| panic!("missing {end}")).0
}

#[test]
fn an_open_that_ends_with_a_remount_publishes_nothing() {
    let start = "pub(crate) unsafe fn finish_registered_create_dispatch(";
    let body = between(HANDLER, start, "    pub(crate) fn pending_create_reservation(");
    let module = format!("use super::*;\nimpl Handler {{\n    {start}{body}}}\n");
    let policy = include_str!("../../nt-io-manager/src/create_remount.rs")
        .split("#[cfg(test)]").next().unwrap().replace("//!", "//");
    let support = SUPPORT.replace("POLICY", &policy);
    compiled_module::run("open-again", &["nt_status"], &support, &module, CASES);
}

#[test]
fn both_services_and_the_parked_open_make_it_again() {
    for (source, service, captured) in [
        (HANDLER, "unsafe fn nt_open_file_service(", "Kind::Open,"),
        (CREATE, "unsafe fn nt_create_file_service(", "Kind::Create,"),
    ] {
        let service = between(source, service, "\n    }\n");
        let again = service.find("create_remount::OPEN_AGAIN").expect("the service knows the result");
        let capture = service.find(captured).expect("the service keeps its inputs");
        assert!(again < capture && service[capture..].contains("create_remount::given_up("));
    }
    let retry = between(WORK, "Some((OPEN_AGAIN, false)) => {", "Some((status, false))");
    assert!(retry.contains("MAX_OPEN_ATTEMPTS") && retry.contains("Phase::Lookup"));
}

#[test]
fn a_pended_open_has_its_caller_issue_the_call_again() {
    let publication = between(COMPLETION, "create_remount::asks_for_remount(",
        "} else if (completed.status as i32) < 0 {");
    assert!(publication.contains("cancel_hosted_create_publication(file_id, reservation)")
        && publication.contains("OPEN_AGAIN"));
    let reply = between(COMPLETION, "let replied = if terminal_status", "if !replied {");
    assert!(reply.contains("reply_open_again(nt_handler, &pending, cap)"));
}

#[test]
fn a_pended_attribute_query_does_not_take_a_remount_for_an_opened_file() {
    let create = between(COMPLETION, "expect(\"attribute CREATE lost its File\");", "} else {\n                    let mut output");
    assert!(create.contains("create_remount::asks_for_remount(")
        && create.contains("if remount || (create.status as i32) < 0")
        && create.contains("create_remount::OPEN_AGAIN"));
}

#[test]
fn a_drivers_open_follows_its_own_name_to_the_new_volume() {
    let start = "unsafe fn advance_reparse(";
    let body = between(DRIVER, start, "    unsafe fn rollback_published(");
    let module = format!("use super::*;\nimpl Work {{\n    pub {start}{body}}}\n");
    let policy = include_str!("../../nt-io-manager/src/create_remount.rs")
        .split("#[cfg(test)]").next().unwrap().replace("//!", "//");
    let support = DRIVER_SUPPORT.replace("POLICY", &policy);
    compiled_module::run("driver-open-again", &["nt_status"], &support, &module, DRIVER_CASES);
}

const SUPPORT: &str = r##"
mod nt_io_manager { pub mod create_remount { POLICY } }
mod create_refusal_trace { pub fn report(_: usize, _: u64, _: u8, _: u32) {} }
mod nt_fs { pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc000_0010; }
mod driver_launch {
    pub fn cancel_hosted_file_lifecycle_reservation(_: u64) -> bool { true }
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Reservation(pub u64);
pub enum HostedCreateDispatch {
    Pending,
    Completed {
        status: u32, information: u64, file_id: u64, fs_context: u64,
        reservation: Option<Reservation>, lifecycle_reserved: bool,
    },
}
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct HostedCreatePublication {
    pub status: u32, pub information: u64, pub handle: u64, pub wake_server_fid: u64,
}
#[derive(Default)]
pub struct Handler { pi: usize, published: Vec<u64>, released: Vec<u64> }
impl Handler {
    unsafe fn publish_registered_create(
        &mut self, _: u8, file: u64, _: u64, reservation: Reservation, _: u32, _: u64,
        status: u32, information: u64,
    ) -> Result<HostedCreatePublication, u32> {
        self.published.push(file);
        Ok(HostedCreatePublication { status, information, handle: reservation.0, wake_server_fid: 0 })
    }
    fn publish_bound_file_handle(&mut self, reservation: Reservation) -> Result<u64, u32> {
        Ok(reservation.0)
    }
    fn release_hosted_create_reservation(&mut self, file: u64, _: Reservation) {
        self.released.push(file);
    }
}
"##;

const CASES: &str = r##"
fn finish(status: u32, information: u64) -> (HostedCreatePublication, Handler) {
    let mut handler = Handler::default();
    let dispatch = HostedCreateDispatch::Completed {
        status, information, file_id: 7, fs_context: 1,
        reservation: Some(Reservation(0x40)), lifecycle_reserved: false,
    };
    let publication = unsafe { handler.finish_registered_create_dispatch(dispatch, 0, 0, 0) };
    (publication.unwrap(), handler)
}

#[test]
fn a_remount_releases_the_file_and_the_handle() {
    let (publication, handler) = finish(0x104, 1);
    assert_eq!((publication.status, publication.handle), (0xe052_4d4e, 0));
    assert_eq!((handler.published, handler.released), (vec![], vec![7]));
}

#[test]
fn an_ordinary_open_is_published() {
    let (publication, handler) = finish(0, 1);
    assert_eq!((publication.status, publication.handle), (0, 0x40));
    assert_eq!((handler.published, handler.released), (vec![7], vec![]));
}
"##;

const DRIVER_SUPPORT: &str = r##"
mod create_remount { POLICY }
pub use create_remount::asks_for_remount;
pub const STATUS_REPARSE_LOCAL: u32 = 0x104;
pub const STATUS_NOT_SUPPORTED_LOCAL: u32 = 0xc000_00bb;
pub const STATUS_UNSUCCESSFUL_LOCAL: u32 = 0xc000_0001;
pub const MAX_REPARSE_TRAVERSAL: u8 = 32;
pub type Name = Vec<u16>;
pub mod hosted_io_create_file_ingress {
    pub struct OpenTarget {
        pub device_id: u64, pub mounting: Option<u64>, pub relative_name: Vec<u16>,
    }
    pub fn copy_name(name: &[u16]) -> Result<Vec<u16>, u32> { Ok(name.to_vec()) }
    /// The changed disc: volume 5 is being offered to the file systems.
    pub fn open_target(name: &[u16], insensitive: bool, _: u32) -> Result<OpenTarget, u32> {
        if name == [1, 2] {
            assert!(!insensitive, "the caller's own attributes are kept");
            Ok(OpenTarget { device_id: 5, mounting: Some(5), relative_name: vec![] })
        } else {
            assert!(insensitive);
            Ok(OpenTarget { device_id: 6, mounting: None, relative_name: vec![9] })
        }
    }
}
pub mod driver_launch {
    pub mod hosted_reparse_name {
        pub unsafe fn capture(_: u64, _: u64) -> Result<Vec<u16>, u32> { Ok(vec![8]) }
    }
}
pub mod completion_retry { pub fn retried(result: Result<(), u32>) -> Result<(), u32> { result } }
pub fn require_file_device_ready_for_dispatch(device: u64) -> Result<(), u32> {
    assert_eq!(device, 6, "a volume without a file system takes no open yet");
    Ok(())
}
pub fn acknowledge_completed_irp(_: u64) -> Result<(), u32> { Ok(()) }
pub fn abandon_unpublished_hosted_file(_: u64) -> Result<(), u32> { Ok(()) }
pub struct Completion;
impl Completion { pub fn cancel_reserved_file_handle(&mut self, _: u64) -> Result<(), u32> { Ok(()) } }
pub fn with_file_completion<R>(work: impl FnOnce(&mut Completion) -> R) -> R { work(&mut Completion) }
#[derive(Clone, Copy, PartialEq)]
pub enum Phase { Terminal, Finished }
pub struct Irp;
impl Irp { pub fn raw(&self) -> u64 { 3 } }
pub struct Delivery(pub Phase);
impl Delivery {
    pub fn phase(&self) -> Phase { self.0 }
    pub fn irp(&self) -> Option<Irp> { Some(Irp) }
    pub fn enter_reparse_backend_ack(&mut self) -> Result<(), u32> { Ok(()) }
    pub fn acknowledge_backend(&mut self) -> Result<(), u32> { Ok(()) }
    pub fn finish(&mut self) -> Result<(), u32> { self.0 = Phase::Finished; Ok(()) }
    pub fn finish_inline_reparse(&mut self) -> Result<(), u32> { self.finish() }
}
pub struct ReparseTarget {
    pub open: hosted_io_create_file_ingress::OpenTarget, pub absolute_name: Name,
}
pub struct Request {
    pub name: Name, pub root_directory: u64, pub object_attributes: u32, pub desired_access: u32,
}
pub struct Captured {
    pub request: Request, pub device_id: u64, pub mounting: Option<u64>,
    pub related_file: Option<()>, pub related_file_id: Option<u64>, pub relative_name: Name,
}
pub struct Work {
    pub captured: Captured, pub terminal: Option<(u32, u64)>, pub delivery: Option<Delivery>,
    pub reparse_target: Option<ReparseTarget>, pub reparse_hops: u8, pub file_id: Option<u64>,
    pub target: Option<()>, pub backend_ack_entered: bool, pub completion_reserved: bool,
    pub lifecycle_reserved: bool, pub failed: Option<u32>,
}
impl Work {
    pub unsafe fn fail_reparse(&mut self, status: u32) -> Result<(), u32> {
        self.failed = Some(status);
        Ok(())
    }
}
"##;

const DRIVER_CASES: &str = r##"
fn work(information: u64) -> Work {
    Work {
        captured: Captured {
            request: Request {
                name: vec![1, 2], root_directory: 0, object_attributes: 0, desired_access: 1,
            },
            device_id: 4, mounting: None, related_file: None, related_file_id: None,
            relative_name: vec![2],
        },
        terminal: Some((0x104, information)), delivery: Some(Delivery(Phase::Terminal)),
        reparse_target: None, reparse_hops: 0, file_id: Some(7), target: Some(()),
        backend_ack_entered: false, completion_reserved: true, lifecycle_reserved: false,
        failed: None,
    }
}

#[test]
fn a_remount_waits_for_the_volume_that_is_there_now() {
    let mut work = work(1);
    unsafe { work.advance_reparse() }.unwrap();
    assert_eq!(work.failed, None);
    assert_eq!((work.captured.device_id, work.captured.mounting), (5, Some(5)));
    assert_eq!(work.captured.request.name, [1, 2]);
    assert!(work.delivery.is_none() && work.file_id.is_none() && work.terminal.is_none());
    assert_eq!(work.reparse_hops, 1);
}

#[test]
fn a_changed_name_is_still_followed() {
    let mut work = work(0);
    unsafe { work.advance_reparse() }.unwrap();
    assert_eq!((work.captured.device_id, work.captured.mounting), (6, None));
    assert_eq!((work.captured.request.name, work.captured.relative_name), (vec![8], vec![9]));
}

#[test]
fn other_tags_a_relative_open_and_too_many_attempts_end_it() {
    let mut tag = work(0xa000_0003);
    unsafe { tag.advance_reparse() }.unwrap();
    assert_eq!(tag.failed, Some(0xc000_00bb));
    let mut relative = work(1);
    relative.captured.request.root_directory = 0x10;
    unsafe { relative.advance_reparse() }.unwrap();
    assert_eq!(relative.failed, Some(0xc000_00bb));
    let mut many = work(1);
    many.reparse_hops = 32;
    unsafe { many.advance_reparse() }.unwrap();
    assert_eq!(many.failed, Some(0xc000_0001));
}
"##;
