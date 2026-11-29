//! Broad win32k argument writers must not touch a parked dispatch's ARG captures.

const LAYOUT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const CAPTURE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/win32k_arg_capture.rs");
const ROUTE: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");

fn compact(source: &str) -> String {
    source.chars().filter(|ch| !ch.is_whitespace()).collect()
}

#[test]
fn full_general_marshal_writes_end_before_exact_capture_leases_begin() {
    let layout = compact(LAYOUT);
    let capture = compact(CAPTURE);
    let owner = compact(OWNER);
    let route = compact(ROUTE);

    assert!(layout.contains("WIN32K_ARG_GENERAL_FRAMES:u64=4;"));
    assert!(layout.contains(
        "WIN32K_ARG_CAPTURE_BASE:u64=WIN32K_ARG_VADDR+WIN32K_ARG_GENERAL_BYTES;"
    ));
    assert!(layout.contains("WIN32K_ARG_CAPTURE_FRAMES:u64=3;"));
    assert!(layout.contains(
        "WIN32K_MESSAGE_STAGE_BASE:u64=WIN32K_ARG_CAPTURE_BASE+WIN32K_ARG_CAPTURE_FRAMES*0x1000;"
    ));
    assert!(layout.contains(
        "WIN32K_ARG_FRAMES:u64=WIN32K_ARG_GENERAL_FRAMES+WIN32K_ARG_CAPTURE_FRAMES+2;"
    ));
    assert!(capture.contains("WIN32K_ARG_CAPTURE_BASE+slot*RC_ARG_CAPTURE_SLOT"));
    assert!(capture.contains("RC_ARG_CAPTURE_SLOT:u64=0x0240;"));
    assert!(owner.contains("SLOT_COUNT:usize=16;"));
    assert!(capture.contains(
        "RC_ARG_CAPTURE_SLOT*RC_ARG_CAPTURE_SLOTS<=win32k_subsystem::WIN32K_ARG_CAPTURE_FRAMES*0x1000"
    ));

    // These six native sites historically clear the whole general marshal arena.
    // Preserve their existing accepted lengths while moving the capture leases.
    assert!(route.contains("win32k_subsystem::WIN32K_ARG_GENERAL_BYTESasusize,"));
    assert!(route.contains("WIN32K_CREATE_BITMAP_STAGE_BYTES,"));
    assert!(route.matches("WIN32K_TEXT_EXTENT_STAGE_BYTES,").count() >= 2);
    assert!(route.contains("WIN32K_CHAR_WIDTH_STAGE_BYTES,"));
    assert!(route.contains("letarg_bytes=win32k_subsystem::WIN32K_ARG_GENERAL_BYTESasusize;"));
    assert!(capture.contains("WIN32K_CREATE_BITMAP_STAGE_BYTES:usize=0x4000;"));
    assert!(capture.contains("WIN32K_TEXT_EXTENT_STAGE_BYTES:usize=0x4000;"));
    assert!(capture.contains("WIN32K_CHAR_WIDTH_STAGE_BYTES:usize=0x4000;"));

    let general_end = 4 * 0x1000;
    let capture_end = general_end + 3 * 0x1000;
    let full_arg_end = capture_end + 2 * 0x1000;
    assert_eq!(general_end, 0x4000);
    assert!(16 * 0x240 <= 3 * 0x1000);
    assert_eq!(capture_end, 0x7000);
    assert_eq!(full_arg_end, 0x9000);
    assert!(full_arg_end <= 0x24000, "the LPC window must remain disjoint");
}
