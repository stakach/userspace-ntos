//! The native left-button receipt must cover both completed output paths.

#[test]
fn retained_message_receipt_follows_authenticated_copyout() {
    let direct = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
    let retained = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
    let start = retained.find("unsafe fn process_completed_user_callback_outer_dispatch(").unwrap();
    let end = retained[start..].find("// Outputs staged in the shared argument page").unwrap() + start;
    let route = &retained[start..end];
    let validation = route.find("message_dispatch_output_length_matches_result(").unwrap();
    let copyout = route.find("!img_spawn::client_copyout_mapped(").unwrap();
    let receipt = route.find("observe_copied_left_button_message(")
        .expect("retained completion must observe the exact copied MSG");
    assert!(validation < copyout && copyout < receipt);
    assert!(route[..receipt].contains("dispatch.arg_snapshot_len as usize != output_len"));
    assert!(route[..receipt].contains("return CompletedEffect::Uncertain;"));
    assert!(route[..receipt].contains("if let Some(context) = dispatch.dispatch_context"));
    assert!(route[receipt..].contains("context.dispatch_id, b\"retained\""));

    let direct_start = direct.find("// Observe only complete, copied-back left-button MSGs").unwrap();
    let direct_end = direct[direct_start..].find("// #620:").unwrap() + direct_start;
    assert!(direct[direct_start..direct_end].contains("observe_copied_left_button_message("));
}
