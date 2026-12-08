//! The GUI owner row lives in a Vec; native copyout and Reply can reenter the dispatcher and
//! reserve another row. No borrowed row may survive either call or a physical page write.

const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn gui_copyout_releases_row_before_reentrant_native_effects() {
    let begin = OWNER.find("pub(crate) unsafe fn resume_capture_and_reply(").unwrap();
    let end = OWNER[begin..].find("pub(crate) unsafe fn next_retry(").unwrap() + begin;
    let body = &OWNER[begin..end];
    assert!(body.contains("let pump = row.snapshot.pump;"),
        "the retained pump must be copied out of its movable owner row");
    assert!(body.contains("&mut pump, &mut effect_entered"),
        "native copyout must use local state and reacquire the owner afterward");
    assert!(body.contains("component_pump_continue_claimed_gui_copyout_reply(")
        && body.contains("&snapshot.channel, &pump, claim, false"),
        "the claimed physical Reply must receive a local pump, never a reference into the row");
    assert!(body.contains("native_in_flight"),
        "reentry must observe a durable fence before the native capture");
}

#[test]
fn gui_classification_releases_its_movable_row_before_native_completion() {
    let begin = OWNER.find("pub(crate) unsafe fn classify_once(").unwrap();
    let end = OWNER[begin..].find("pub(crate) unsafe fn mark_terminal(").unwrap() + begin;
    let body = &OWNER[begin..end];
    let fence = body.find("row.native_in_flight = true;")
        .expect("classification must fence reentry before native completion");
    let classify = body.find("classify_ordinary_gui_copyout_result(snapshot, pump, service_wait, nested_user_callback)")
        .expect("classification must use local copies, not a borrow into ROWS");
    let clear = body.find("row.native_in_flight = false;")
        .expect("classification must release the fence after recording the result");
    assert!(fence < classify && classify < clear);
}

#[test]
fn gui_handoff_captures_page_before_borrowing_the_owner_table() {
    let begin = OWNER.find("pub(crate) unsafe fn retain_ordinary_gui_copyout(").unwrap();
    let end = OWNER[begin..].find("fn exact(").unwrap() + begin;
    let body = &OWNER[begin..end];
    let capture = body.find("let Some(shared_resume) = try_capture_exact_shared_resume_snapshot")
        .expect("handoff captures the exact shared page");
    let borrow = body.find("let rows = &mut *core::ptr::addr_of_mut!(ROWS);")
        .expect("handoff records the captured page in its owner");
    assert!(capture < borrow, "page capture cannot keep a movable owner-table borrow alive");
}
