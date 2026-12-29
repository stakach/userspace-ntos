//! #1389: after a disc change `cdfs` answers an open with `STATUS_REPARSE` and `IO_REMOUNT`. That
//! is no opened file: nothing may be published, and the open has to be made again.

mod compiled_module;

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const CREATE: &str = include_str!("../../../components/ntos-executive/src/exec_file_create.rs");
const WORK: &str =
    include_str!("../../../components/ntos-executive/src/native_file_target_open_work.rs");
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

const SUPPORT: &str = r##"
mod nt_io_manager { pub mod create_remount { POLICY } }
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
pub struct Handler { published: Vec<u64>, released: Vec<u64> }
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
