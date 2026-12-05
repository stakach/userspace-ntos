//! A returned Receive frame may still own the shared win32k publication after its physical
//! lane parks. The next hosted Call must keep its original message and Reply until admission.

fn source(name: &str) -> String {
    std::fs::read_to_string(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../components/ntos-executive/src")
            .join(name),
    ).unwrap()
}

#[test]
fn busy_page_keeps_undelivered_win32k_call_in_its_original_owner() {
    let hosted = source("component_ingress_hosted.rs");
    let selector = hosted.split("pub(crate) unsafe fn take_hosted_with(").nth(1).unwrap();
    let selector = selector.split("let row = (&mut *core::ptr::addr_of_mut!(CALLS))[index]")
        .next().unwrap();
    assert!(selector.contains("component_shared_publication_is_busy()")
        && selector.contains("win32k_busy_handback::undelivered_shared_page_call(")
        && selector.contains("WIN32K_SERVICE_BASE"),
        "the undelivered selector must use the tested wire classifier behind the busy page");
    assert!(selector.contains("call.message().word(0)")
        && !selector.contains("call.message().registers()[0]"),
        "a zero-word Call cannot be held using stale MR0 contents");
}

