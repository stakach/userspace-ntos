//! #768: creation attributes must be admitted before an object can be allocated or opened.
//!
//! The native service has no host-executable `ExecNtHandler` harness. These source-order
//! guards cover the entry points where an anonymous event and an existing OPENIF name
//! previously bypassed the create privilege check. Subject/mode semantics belong to the
//! shared admission contract's executable crate tests.

const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const DEBUG_OBJECT: &str = include_str!("../../../components/ntos-executive/src/exec_debug_object.rs");
const FILE_CREATE: &str = include_str!("../../../components/ntos-executive/src/exec_file_create.rs");

fn between<'a>(source: &'a str, start: &str, end: &str) -> &'a str {
    source
        .split_once(start)
        .expect("create entry point")
        .1
        .split_once(end)
        .expect("following entry point")
        .0
}

fn order(source: &str, earlier: &str, later: &str) {
    let earlier_index = source
        .find(earlier)
        .unwrap_or_else(|| panic!("missing `{earlier}`"));
    let later_index = source
        .find(later)
        .unwrap_or_else(|| panic!("missing `{later}`"));
    assert!(earlier_index < later_index, "`{earlier}` must precede `{later}`");
}

#[test]
fn permanent_unnamed_event_is_admitted_before_anonymous_allocation() {
    let service = between(
        HANDLER,
        "NativeService::NtCreateEvent => {",
        "NativeService::NtOpenEvent => unsafe {",
    );
    // OA==0 contains no OBJ_PERMANENT and remains an ordinary anonymous create.
    order(service, "if oa == 0 {", "self.capture_named_object_attributes(oa)");
    let captured = service
        .split_once("self.capture_named_object_attributes(oa)")
        .expect("raw ObjectAttributes capture")
        .1;
    order(
        captured,
        "self.admit_created_object_attributes(&captured, ctx.previous_mode)",
        "let Some(path) = captured.path() else {",
    );
    order(
        captured,
        "self.admit_created_object_attributes(&captured, ctx.previous_mode)",
        "self.obj_create_anon_event(auto_reset, init_state)",
    );
}

#[test]
fn permanent_openif_checks_creation_privilege_before_existing_name_resolution() {
    // Named dispatcher and completion-port creates resolve the name in `create_named_object`.
    for start in [
        "NativeService::NtCreateEvent => {",
        "NativeService::NtCreateTimer => unsafe {",
        "NativeService::NtCreateSemaphore => unsafe {",
        "NativeService::NtCreateMutant => unsafe {",
        "NativeService::NtCreateIoCompletion => unsafe {",
    ] {
        let service = between(HANDLER, start, "\n            NativeService::");
        let captured = service
            .split_once("self.capture_named_object_attributes(oa)")
            .expect("attributes capture")
            .1;
        order(
            captured,
            "self.admit_created_object_attributes(",
            "self.create_named_object(",
        );
    }

    let job = between(HANDLER, "unsafe fn nt_create_job_object(", "unsafe fn nt_open_job_object(");
    let job = job
        .split_once("self.capture_named_object_attributes(args[2])")
        .expect("job attributes capture")
        .1;
    order(
        job,
        "self.admit_created_object_attributes(captured, previous_mode)",
        "self.obj_resolve(path, root)",
    );

    let debug = between(
        DEBUG_OBJECT,
        "pub(super) unsafe fn nt_create_debug_object(",
        "unsafe fn open_existing_named_debug_object(",
    );
    let debug = debug
        .split_once("self.capture_named_object_attributes(address)")
        .expect("debug attributes capture")
        .1;
    order(
        debug,
        "self.admit_created_object_attributes(captured, previous_mode)",
        "self.obj_resolve(path, root)",
    );
}

#[test]
fn permanent_file_creation_is_admitted_before_file_parse_or_irp() {
    let create = between(
        FILE_CREATE,
        "pub(super) unsafe fn nt_create_file_service(",
        "let parse_root = match self.resolve_file_parse_root(&captured)",
    );
    order(
        create,
        "self.capture_file_object_attributes(args[2])",
        "self.admit_created_object_attribute_bits(captured.attributes, previous_mode)",
    );
}

#[test]
fn permanent_named_pipe_creation_is_admitted_before_file_parse_or_irp() {
    let create = between(
        HANDLER,
        "NativeService::NtCreateNamedPipeFile => unsafe {",
        "NativeService::NtCreatePort => unsafe {",
    );
    order(
        create,
        "self.capture_file_object_attributes(args[2])",
        "self.admit_created_object_attribute_bits(captured.attributes, ctx.previous_mode)",
    );
    order(
        create,
        "self.admit_created_object_attribute_bits(captured.attributes, ctx.previous_mode)",
        "self.resolve_file_parse_root(&captured)",
    );
}

#[test]
fn permanent_token_creation_is_admitted_before_token_insertion() {
    let create = between(HANDLER, "unsafe fn nt_create_token(", "unsafe fn nt_open_thread_token(");
    order(
        create,
        "captured_oa = Some(oa);",
        "self.admit_created_object_attribute_bits(",
    );
    order(
        create,
        "self.admit_created_object_attribute_bits(",
        "self.token_store.insert_created(",
    );
}

#[test]
fn native_create_admission_uses_the_executable_caller_contract() {
    let admission = between(
        HANDLER,
        "fn admit_created_object_attribute_bits(",
        "unsafe fn validate_process_thread_create_attributes(",
    );
    assert!(admission.contains(
        "nt_user_host::native_caller_subject::admit_permanent_object_creation("
    ));
}

#[test]
fn process_and_thread_type_invalid_attributes_are_rejected_before_publication() {
    let thread_ex = between(
        HANDLER,
        "unsafe fn nt_create_thread_ex_service(",
        "let create_suspended =",
    );
    order(
        thread_ex,
        "self.validate_process_thread_create_attributes(args[2])",
        "let caller_pid =",
    );

    let process = between(
        HANDLER,
        "unsafe fn nt_create_process_service(",
        "unsafe fn nt_wait_for_debug_event_service(",
    );
    order(
        process,
        "self.validate_process_thread_create_attributes(args[2])",
        "match crate::process_image_snapshot_work::submit_routed_process_image(",
    );

    let legacy_thread = between(
        HANDLER,
        "NativeService::NtCreateThread => {",
        "NativeService::NtCreateEvent => {",
    );
    order(
        legacy_thread,
        "self.validate_process_thread_create_attributes(args[2])",
        "let captured = match nt_thread_start::amd64_context::CapturedAmd64Context::capture(",
    );
}
