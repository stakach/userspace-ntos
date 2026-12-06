//! A settled Explorer position is a Start-menu latency endpoint only for the
//! unique, live StartMenu2 window created by that process. The first other
//! Explorer HWND remains a raw position observation, not a menu role.

const TRACE: &str = include_str!("../../../components/ntos-executive/src/start_menu_latency_trace.rs");
const DIRECT: &str = include_str!("../../../components/ntos-executive/src/executor/syscall_win32k.rs");
const RETAINED: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PROVIDER: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");

fn function<'a>(source: &'a str, signature: &str) -> &'a str {
    let after = source.split_once(signature).expect(signature).1;
    let (_, body) = after.split_once('{').expect("function body");
    let mut depth = 1;
    for (offset, byte) in body.bytes().enumerate() {
        match byte {
            b'{' => depth += 1,
            b'}' => {
                depth -= 1;
                if depth == 0 {
                    return &body[..offset];
                }
            }
            _ => {}
        }
    }
    panic!("unclosed function {signature}");
}

#[test]
fn native_start_position_requires_the_live_exact_menu_role_before_timing_completion() {
    let position = function(TRACE, "pub(crate) fn positioned_window(");
    let role = position.find("matches_position(")
        .expect("live exact StartMenu2 role check");
    let menu_completion = position.find("addr_of_mut!(MENU_PHASES)).observe_position(")
        .expect("role-verified timing endpoint");
    let raw_completion = position.find("addr_of_mut!(PHASES)).observe_position(")
        .expect("independent first-Explorer-position metric");
    assert!(role < menu_completion,
        "an unrelated first Explorer HWND must not consume the Start request");
    assert!(TRACE.contains("StartMenuPositionWindow"),
        "the role check needs a fresh canonical HWND, native WND and tray identity");
    assert!(menu_completion < raw_completion,
        "the raw first-position metric must remain independent of menu attribution");
    assert!(TRACE.contains("StartMenuWindowRoles")
        && TRACE.contains("StartMenuWindowIdentity::from_settled_creation")
        && TRACE.contains(".observe_creation("),
        "native creation must feed the bounded unique-role contract");
}

#[test]
fn native_menu_creation_is_recorded_only_after_both_completion_modes_settle() {
    assert!(DIRECT.contains("StartMenuPositionCompletion::SettledImmediate")
        && DIRECT.contains("start_menu_latency_trace::settled_window_creation("),
        "the direct completed CreateWindowEx path must publish its role receipt");
    assert!(RETAINED.contains("StartMenuPositionCompletion::SettledRetained")
        && RETAINED.contains("start_menu_latency_trace::settled_window_creation("),
        "the retained completed CreateWindowEx path must publish its role receipt");
}

#[test]
fn native_role_receipt_comes_from_the_live_user_table_and_class_atoms() {
    let entry = function(PROVIDER, "unsafe fn observed_window_entry(");
    assert!(entry.contains("resolve_user_handle_entry(hwnd)")
        && entry.contains("entry.object_type != 1")
        && entry.contains("user_handle_owner_process(entry)")
        && entry.contains("current_w32thread()"),
        "a numeric HWND or caller string alone cannot establish a live window");
    let captured = function(PROVIDER, "unsafe fn publish_start_menu_window_witness(");
    for evidence in ["entry.canonical", "entry.object",
        "observed_window_class(entry.object)", "observed_tray_for_window(entry.object)"] {
        assert!(captured.contains(evidence), "missing provider role evidence: {evidence}");
    }
}
