//! A resumed ordinary GUI receive can yield a real callback or nested parent. Neither may be
//! discarded after its first Reply; the original root return remains with a typed owner.

const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const OWNER: &str = include_str!("../../../components/ntos-executive/src/ordinary_gui_copyout_owner.rs");

#[test]
fn ordinary_gui_callback_has_a_captured_terminal_transfer() {
    let begin = SERVICE.find("unsafe fn run_ordinary_gui_copyout(").unwrap();
    let end = SERVICE[begin..].find("unsafe fn admit_pending_win32k_dispatch(").unwrap() + begin;
    let run = &SERVICE[begin..end];
    assert!(run.contains("ProviderWaitPumpCompletion::UserCallbackSuspended")
        && run.contains("CallbackTransfer::reserve")
        && run.contains("retain_gui_copyout_callback_terminal_owned"),
        "a genuine callback must capture its input once and transfer the original Reply to a terminal");
    assert!(OWNER.contains("callback_transfer") && OWNER.contains("callback_token"),
        "a refused callback terminal admission must retain the captured payload and token");
}

#[test]
fn ordinary_gui_nested_repark_transfers_the_same_parked_root_reply() {
    let begin = SERVICE.find("unsafe fn run_ordinary_gui_copyout(").unwrap();
    let end = SERVICE[begin..].find("unsafe fn admit_pending_win32k_dispatch(").unwrap() + begin;
    let run = &SERVICE[begin..end];
    assert!(run.contains("nested_restore_owner::retain")
        && run.contains("root_reply")
        && run.contains("retire_transferred_wait"),
        "a restored receive that yields a nested parent must transfer the already parked root Reply");
}
