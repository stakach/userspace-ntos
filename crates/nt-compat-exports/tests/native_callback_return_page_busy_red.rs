//! KVM 47557948753: a callback return wrote the singleton payload while another
//! dispatch still held the Win32k page. Admission must precede that write.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");
const AUTHORITY: &str = include_str!("../../../components/ntos-executive/src/win32k_shared_page_authority.rs");
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");
const DEFERRED: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");

fn body_after(marker: &str) -> &str {
    let start = GLUE.find(marker).expect("native callback function");
    &GLUE[start..]
}

#[test]
fn lane_ready_callback_defers_while_its_page_is_busy() {
    let readiness = body_after("pub(crate) unsafe fn user_callback_return_readiness(");
    let readiness = &readiness[..readiness.find("\n}\n").expect("readiness end")];
    assert!(readiness.contains("reacquire_readiness("),
        "callback readiness must consult the exact parked page, not only lane order");
    assert!(readiness.contains("SharedPageReacquireReadiness::Busy"),
        "a foreign active holder must defer this callback without touching its Reply");
    assert!(readiness.contains("UserCallbackReturnReadiness::Deferred"));
    assert!(AUTHORITY.contains("authority.reacquire_readiness(identity)"));
    assert!(SYSCALL.contains("UserCallbackReturnReadiness::Deferred =>"));
    assert!(SYSCALL.contains("defer_user_callback_return("));
    assert!(DEFERRED.contains("take_ready_deferred_user_callback_return()"));
}

#[test]
fn callback_restores_its_exact_page_before_copying_or_reading_payload() {
    let completion = body_after("pub(crate) unsafe fn complete_controlled_user_callback(");
    let completion = &completion[..completion.find("\n}\n").expect("completion end")];
    let restore = completion.find("select_and_restore_shared_resume_snapshot_outcome(")
        .expect("exact callback page restore");
    let copy = completion.find("copy_callback_result_to_shared(")
        .expect("callback payload copy");
    let payload_read = completion.find("callback_payload_u32(frame,")
        .expect("callback payload inspection");
    let publish = completion.find("publish_callback_reply(")
        .expect("callback Reply publication");
    assert!(restore < copy && restore < payload_read && restore < publish,
        "foreign active page must be untouched on Busy; the same frame and Reply retry later");
}
