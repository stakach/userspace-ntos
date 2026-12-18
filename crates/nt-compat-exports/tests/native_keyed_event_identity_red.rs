//! RED native wiring guards for #786. The host contract tests exercise rendezvous policy;
//! these guards require the executive to use it instead of retaining the raw-key shortcut.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const ROOT: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn syscall_arm(name: &str, next: &str) -> &'static str {
    HANDLER.split(name).nth(1).expect("keyed-event syscall arm")
        .split(next).next().expect("next syscall arm")
}

#[test]
fn keyed_event_create_and_open_use_real_handles_without_a_synthetic_fallback() {
    assert!(!HANDLER.contains("pub(crate) fn mint_keyed_event_handle("),
        "an anonymous keyed event cannot fall back to an unowned numeric handle");
    assert!(HANDLER.contains("NativeService::NtOpenKeyedEvent =>"),
        "named keyed events need the native open route");
    assert!(!HANDLER.contains("HandleObject::Opaque(KEYEDEVENT_HANDLE_TAG)"),
        "a shared opaque tag cannot distinguish keyed-event object generations");
}

#[test]
fn keyed_event_wait_and_release_check_handle_before_parking() {
    let release = syscall_arm("NativeService::NtReleaseKeyedEvent =>", "NativeService::NtWaitForKeyedEvent =>");
    let wait = syscall_arm("NativeService::NtWaitForKeyedEvent =>", "NativeService::NtSetInformationProcess =>");
    assert!(!release.contains("let _handle = args[0]"));
    assert!(!wait.contains("let _handle = args[0]"));
    assert!(!ROOT.contains("fn find_key(&self, key: u64)"),
        "a raw Key alone can wake a different object or process");
}

#[test]
fn null_handle_uses_the_canonical_permanent_named_object() {
    assert!(HANDLER.contains("b\"KernelObjects\""));
    assert!(HANDLER.contains("DEFAULT_KEYED_EVENT_LEAF"));
    assert!(HANDLER.contains("DEFAULT_KEYED_EVENT_PATH"));
    assert!(HANDLER.contains("admit_default_object"));
}
