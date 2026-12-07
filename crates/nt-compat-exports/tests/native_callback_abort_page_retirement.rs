//! #624: abort must retire a callback's exact parked page before losing its frame.
//!
//! `nt-user-callback` already proves `retire_parked` frees only that dispatch's slot
//! and leaves a concurrent page writer untouched. This guards the native call order.

const GLUE: &str = include_str!("../../../components/ntos-executive/src/win32k_glue.rs");

#[test]
fn abort_retires_each_discarded_callback_page_while_its_dispatch_identity_is_available() {
    let cleanup = GLUE
        .split("unsafe fn restore_all_client_callback_windows()")
        .nth(1)
        .expect("abort cleanup")
        .split("unsafe fn abort_controlled_user_callbacks()")
        .next()
        .unwrap();
    let discard = cleanup.find("active.discard_top()").unwrap();
    let retire = cleanup
        .find("retire_parked(frame.dispatch_context().dispatch_id)")
        .expect("retire the exact parked lease in the discard loop");
    let release = cleanup.find("release_dispatch_output_stage(").unwrap();
    let restore = cleanup.find("restore_client_callback_window(frame)").unwrap();
    assert!(discard < retire && retire < release && retire < restore);

    let abort = GLUE
        .split("unsafe fn abort_controlled_user_callbacks()")
        .nth(1)
        .unwrap()
        .split("fn sas_sequence_matches(")
        .next()
        .unwrap();
    assert!(abort.contains("restore_all_client_callback_windows()"));
    assert!(!abort.contains("retire_parked("),
        "the drained active stack cannot provide a second retirement pass");
}
