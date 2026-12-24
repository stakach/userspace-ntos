//! #988: NtCancelSynchronousIoFile cancels what NtCancelIoFileEx can, chosen by blocked thread.

const CANCEL: &str = include_str!("../../../components/ntos-executive/src/exec_file_cancel_ex.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");

fn body<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("missing {declaration}"));
    let end = source[start..].find("\n    }\n").expect("function end");
    &source[start..start + end]
}

fn position(body: &str, needle: &str) -> usize {
    body.find(needle).unwrap_or_else(|| panic!("missing {needle}"))
}

#[test]
fn the_service_is_routed() {
    assert!(HANDLER.contains(
        "NativeService::NtCancelSynchronousIoFile => unsafe { self.nt_cancel_synchronous_io_file(args) }"
    ));
    assert!(MAIN.contains("(NativeService::NtCancelSynchronousIoFile, 0x41f)"));
}

#[test]
fn both_services_cancel_through_one_owner() {
    for service in ["fn nt_cancel_io_file_ex_service(", "fn nt_cancel_synchronous_io_file("] {
        let service = body(CANCEL, service);
        assert!(service.contains("self.cancel_selected_file_requests(&selected)"));
        assert!(!service.contains("cancel_irp_if_pending"));
    }
}

/// An unwritable status block is refused before anything is cancelled, and the thread handle
/// must allow termination.
#[test]
fn nothing_is_cancelled_before_the_checks() {
    let service = body(CANCEL, "fn nt_cancel_synchronous_io_file(");
    let probe = position(service, "probe_user_output(iosb, 16)");
    let thread = position(service, "THREAD_TERMINATE,");
    let select = position(service, "thread_synchronous_requests(");
    let cancel = position(service, "cancel_selected_file_requests(");
    assert!(probe < thread && thread < select && select < cancel);
}
