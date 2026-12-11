use nt_user_callback::is_focus_transition_message;

#[test]
fn focus_trace_excludes_mouse_activation_and_button_delivery() {
    // ReactOS windowproc notifications that identify an activation/focus
    // transition. WM_MOUSEACTIVATE is the preceding decision, not proof that
    // the transition succeeded or that the button was delivered.
    for message in [0x0006, 0x0007, 0x0008, 0x001c, 0x0086] {
        assert!(is_focus_transition_message(message));
    }
    for message in [0, 0x0021, 0x0201, 0x0202, 0x0203] {
        assert!(!is_focus_transition_message(message));
    }
}
