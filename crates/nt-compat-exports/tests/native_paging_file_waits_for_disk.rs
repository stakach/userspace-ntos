//! smss can ask for its paging file before the native driver owns the disk (#984).

const CREATE: &str =
    include_str!("../../../components/ntos-executive/src/pagefile_create_work.rs");
const HANDOFF: &str =
    include_str!("../../../components/ntos-executive/src/boot_storage_dma_handoff.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let rest = source.split_once(signature).unwrap_or_else(|| panic!("missing {signature}")).1;
    &rest[..rest.find("\n}").expect("end of function")]
}

#[test]
fn the_open_waits_before_it_allocates_a_file() {
    let open = body(CREATE, "unsafe fn open(");
    let wait = open.find("native_takeover_pending(").expect("the open waits for the native disk");
    let file = open.find("allocate_hosted_file(").expect("the open allocates its File");
    assert!(wait < file, "a waiting request has opened nothing");
    assert!(open[wait..file].contains("Err(STATUS_DEVICE_BUSY)"));
    assert!(body(CREATE, "unsafe fn advance(")
        .contains("Err(STATUS_DEVICE_BUSY) => (Stage::Resolve, false)"));
}

#[test]
fn only_a_controller_prepared_for_the_takeover_is_waited_for() {
    let pending = body(HANDOFF, "pub(crate) fn native_takeover_pending(");
    assert!(pending.contains("authority().is_some_and(|owner| owner.ready)"));
    assert!(pending.contains("native_storage_cutover_phase().takeover_pending()"));
}

#[test]
fn a_caller_that_dies_while_waiting_is_released() {
    let drive = body(CREATE, "unsafe fn drive(");
    let gone = drive.find("matches!(request.stage, Stage::Resolve) && request.caller.is_gone(handler)")
        .expect("a dead caller must not wait on");
    assert!(gone < drive.find("while advance(request)").unwrap());
}
