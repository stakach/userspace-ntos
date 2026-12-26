//! #1168: Explorer's directory watcher got STATUS_INVALID_PARAMETER for every folder, because the
//! mounted volume gave IRP_MN_NOTIFY_CHANGE_DIRECTORY to its directory query.

const BACKEND: &str =
    include_str!("../../../components/ntos-executive/src/mounted_volume_backend.rs");
const NOTIFY: &str =
    include_str!("../../../components/ntos-executive/src/mounted_directory_notify.rs");

fn body<'a>(source: &'a str, name: &str) -> &'a str {
    let rest = source.split(name).nth(1).unwrap_or_else(|| panic!("{name}"));
    &rest[..rest.find("\n    }\n").expect("end of function")]
}

#[test]
fn a_notify_request_is_not_a_directory_query() {
    assert!(body(BACKEND, "fn dispatch_irp(").contains("self.directory_control(ctx, irp)"));
    let control = body(NOTIFY, "fn directory_control(");
    assert!(control.contains("IoParameters::NotifyDirectory(parameters) => self.watch_directory("));
}

#[test]
fn a_watch_reaches_every_completion_step_and_both_ways_to_end() {
    for (step, call) in [
        ("fn cancel_irp(", "self.watches.cancel("),
        ("fn service_pending(", "self.service_watches()"),
        ("fn poll_completion(", "self.watches.next_completion()"),
        ("fn copy_completion_output(", "self.watches.copy("),
        ("fn acknowledge_completion(", "self.watches.acknowledge("),
        ("fn cleanup_or_close(", "self.watches.cleanup_file("),
    ] {
        assert!(body(BACKEND, step).contains(call), "{step} misses {call}");
    }
}
