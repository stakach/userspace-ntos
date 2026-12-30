//! #677: `xas_read` copied caller memory through a page's persistent alias without preparing
//! the page, so a read after re-backing or a COW promotion returned the superseded frame (KVM
//! 47858691047: SMSS's `\Device\Null` symbolic-link target read as a `\Device\MailSlot`
//! remnant, stop c000021a). Every caller moves to `process_memory_read_status`, which prepares
//! each page before copying it. The migration ratchet reached zero and `xas_read` is deleted:
//! the ban below keeps any unprepared alias reader from coming back.

use std::{fs, path::Path};

fn sources(dir: &Path, out: &mut Vec<(String, String)>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push((path.display().to_string(), fs::read_to_string(&path).unwrap()));
        }
    }
}

fn executive() -> Vec<(String, String)> {
    let mut out = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../components/ntos-executive/src"),
        &mut out,
    );
    out
}

/// The deleted unprepared readers, by any spelling a reintroduction would use.
const BANNED_READERS: [&str; 2] = ["xas_read(", "read_unicode_string16("];

/// One function's text, from its declaration to its closing brace at four-space indent.
fn function<'a>(source: &'a str, declaration: &str) -> &'a str {
    let start = source.find(declaration).unwrap_or_else(|| panic!("`{declaration}`"));
    let end = source[start..].find("\n    }\n").expect("end of function") + start + 7;
    &source[start..end]
}

#[test]
fn unprepared_alias_readers_are_banned() {
    let sources = executive();
    assert!(sources.len() > 100, "the executive sources were found");
    for (path, source) in &sources {
        for banned in BANNED_READERS {
            assert!(!source.contains(banned),
                "{path} names `{banned}`: caller memory is read only through the prepared reader");
        }
    }
}

#[test]
fn shared_capture_helpers_read_through_the_prepared_reader() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    for (declaration, prepared) in [
        ("unsafe fn user_memory_read(", "self.capture_user_into("),
        ("unsafe fn lpc_user_memory_read(", "self.process_memory_read_status(pi,"),
        ("unsafe fn probe_user_input(", "self.prepare_copy_page(self.pi,"),
        ("unsafe fn pnp_read_u32(", "self.capture_user_u32("),
        ("unsafe fn pnp_read_u64(", "self.capture_user_u64("),
        ("fn read_user_i64(", "self.capture_user("),
    ] {
        let body = function(handler, declaration);
        assert!(body.contains(prepared), "{declaration} must capture via {prepared}");
        assert!(!body.contains("xas_read(") && !body.contains("client_copyin_process_mapped_for("),
            "{declaration} copies through an unprepared alias");
    }
    for (path, source) in executive() {
        assert!(!source.contains("ExecClientMemory"),
            "{path}: nt_security captures go through capture_client");
    }
}

#[test]
fn client_memory_captures_prepare_every_read_and_keep_its_status() {
    let capture = include_str!("../../../components/ntos-executive/src/exec_user_capture.rs");
    let read = function(capture, "    fn read(&self, address: u64, bytes: &mut [u8]) -> bool {");
    assert!(read.contains("handler.process_memory_read_status(pi, address, bytes)"));
    assert!(read.contains("self.fault.set(Some(status))"), "the exact refusal is retained");
    let run = function(capture, "pub(crate) fn capture_client<T>(");
    assert!(run.contains("Some(status) => Err(status)"),
        "a failed read's status wins over the capture's own result");
}

#[test]
fn the_copy_path_prepares_before_it_copies() {
    let copy = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
    let status = function(copy, "pub(crate) unsafe fn process_memory_read_status(");
    assert!(status.contains("PrepareMode::Capture"));
    let inspect = function(copy, "pub(crate) unsafe fn process_memory_inspect_status(");
    assert!(inspect.contains("PrepareMode::Inspect"));
    let mode = function(copy, "unsafe fn process_memory_read_mode(");
    assert!(mode.contains("read_prepared("));
    assert!(mode.contains("ProcessPageReader { handler: self, pi, mode }"));
    let page = function(copy, "pub(crate) unsafe fn copy_read_page(");
    assert!(page.contains("read_prepared_page("));
    assert!(!page.contains("client_copyin_process_mapped_for("),
        "the page reader copies only through the source's prepared copy");
}

#[test]
fn a_read_after_dispatch_inspects_and_never_captures() {
    // A capture after dispatch could name a page-in; for a failed call the syscall tail would
    // then reissue a call that already ran.
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let trace = handler
        .split_once("print_str(b\"[pnp-device-status-result] caller-pid/gen=\");")
        .expect("PnP device-status receipt")
        .1
        .split_once("print_str(b\" status=0x\");")
        .expect("end of receipt operands")
        .0;
    assert!(trace.contains("self.inspect_user(buffer.saturating_add(16))"));
    assert!(trace.contains(".inspect_user_unicode_string16(buffer)"));
    assert!(!trace.contains("pnp_read_u32(") && !trace.contains("pnp_read_device_instance("),
        "the receipt captures after dispatch");
}

#[test]
fn names_are_captured_once_through_the_prepared_unicode_reader() {
    let executive = executive();
    // The permissive readers (silent truncation, PE-file and mirror fallbacks) are gone.
    for retired in [
        "fn read_lpc_name(", "fn read_ustr_pe(", "fn read_objattr_name(", "fn read_objattr_name_pe(",
        "fn read_registry_ustr_units(", "fn read_registry_ustr_name(", "fn read_registry_objattr_name(",
        "fn effective_objattr_name(", "fn smss_read_ustr(", "fn smss_read_objattr_name(",
        "fn smss_read_unicode(", "fn capture_object_attributes(", "fn capture_client_id(",
    ] {
        for (path, source) in &executive {
            assert!(!source.contains(retired), "{path} still defines {retired}");
        }
    }
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    for (declaration, prepared) in [
        ("unsafe fn pnp_read_device_instance(", "self.capture_user_unicode_string16(self.pi,"),
        ("unsafe fn read_directory_pattern(", "self.capture_process_unicode_string16(self.pi,"),
        ("unsafe fn capture_driver_service_registry_path(", "self.capture_process_unicode_string16(self.pi,"),
        ("unsafe fn copyin_atom_name(", "self.capture_user_into(name_va,"),
        ("unsafe fn capture_volume_driver_name(", "self.capture_user_into(input,"),
        ("unsafe fn nt_set_thread_name(", "self.capture_user_into(buffer,"),
    ] {
        let body = function(handler, declaration);
        assert!(body.contains(prepared), "{declaration} must capture via {prepared}");
        assert!(!body.contains("xas_read("), "{declaration} reads through an unprepared alias");
    }
    let capture = include_str!("../../../components/ntos-executive/src/exec_user_capture.rs");
    let name = function(capture, "unsafe fn nt_name(");
    assert!(name.contains("self.process_unicode_string16(pi, string, mode,"));
    let copy = include_str!("../../../components/ntos-executive/src/exec_virtual_memory_copy.rs");
    let unicode = function(copy, "pub(crate) unsafe fn process_unicode_string16(");
    assert!(unicode.contains("capture_unicode_string16("),
        "the header and buffer go through the one host-tested UNICODE_STRING capture");
}

/// One `handle_service` arm: from its pattern to the next top-level service arm.
fn service_arm<'a>(handler: &'a str, service: &str) -> &'a str {
    let pattern = format!("\n            NativeService::{service} =>");
    let start = handler.find(&pattern).unwrap_or_else(|| panic!("{service} arm"));
    let rest = &handler[start + pattern.len()..];
    let end = rest.find("\n            NativeService::").unwrap_or(rest.len());
    &rest[..end]
}

/// S3: `handle_service`'s inline captures read through the prepared reader before their first
/// effect: no inline `xas_read` is left in the dispatch.
#[test]
fn handle_service_inline_captures_are_prepared() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let dispatch = function(handler, "    fn handle_service(");
    assert!(!dispatch.contains("xas_read("), "handle_service copies through an unprepared alias");
    for service in [
        "NtRaiseHardError", "NtConnectPort", "NtSetTimer", "NtSetInformationThread",
        "NtOpenEventPair", "NtQuerySymbolicLinkObject",
        "NtDebugContinue", "NtSetInformationDebugObject", "NtFsControlFile",
        "NtSetSystemInformation", "NtQueryEaFile", "NtQueryQuotaInformationFile",
        "NtCreateIoCompletion", "NtOpenIoCompletion", "NtQueryIoCompletion",
        "NtSetInformationFile",
    ] {
        let arm = service_arm(handler, service);
        assert!(!arm.contains("xas_read("), "{service} copies through an unprepared alias");
        assert!(arm.contains("self.capture_user"), "{service} captures through the prepared reader");
    }
    // The input of a query is read before anything is written.
    let processors =
        include_str!("../../../components/ntos-executive/src/exec_processor_information.rs");
    let query = function(processors, "    pub(super) unsafe fn nt_query_system_information_ex(");
    assert!(!processors.contains("xas_read(") && query.contains("self.capture_user_u32(input)"));
    assert!(!query.contains("xas_write") && !query.contains("xas_try_write"));
    let views = include_str!("../../../components/ntos-executive/src/exec_section_views.rs");
    assert!(!views.contains("xas_read(") && views.contains("self.capture_user_u64("));
    let remove = include_str!("../../../components/ntos-executive/src/exec_remove_io_completion.rs");
    assert!(!remove.contains("xas_read("), "a completion remove copies through an unprepared alias");
    let timeout = remove.find("self.capture_user_u64(timeout_ptr)").expect("timeout capture");
    assert!(timeout < remove.find("xas_try_write_buf(").expect("writes"),
        "a capture after a write could reissue the remove");
    // NtRaiseHardError has written its response before it reads the TEB's hard-error mode.
    let hard_error = service_arm(handler, "NtRaiseHardError");
    let response = hard_error.find("self.xas_write_u32(response,").expect("response write");
    let mode = hard_error.find("self.inspect_user::<4>(teb + 0x16b0)").expect("TEB mode inspect");
    assert!(response < mode, "a read after the response write must not name a page-in");
    // NtQueryIoCompletion captures both buffers before it writes either (ReactOS order).
    let query = service_arm(handler, "NtQueryIoCompletion");
    let last_capture = query.rfind("self.capture_user::<4>(").expect("captures");
    let first_write = query.find("self.xas_write_buf(").expect("writes");
    assert!(last_capture < first_write, "a capture after a write could reissue the query");
}

/// S4a: the token, access-check, privilege, impersonation, secure LPC and SRM services capture
/// their inputs through the prepared reader before their first effect.
#[test]
fn security_and_lpc_service_captures_are_prepared() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let access_check = include_str!("../../../components/ntos-executive/src/exec_access_check.rs");
    let common = function(access_check, "fn nt_access_check_common(");
    assert!(!common.contains("xas_read(") && common.contains("self.capture_user"));
    for declaration in [
        "fn nt_privilege_check(", "fn nt_duplicate_token(",
        "fn nt_create_token(", "fn read_port_message_identity(", "fn nt_impersonate_thread(",
        "fn nt_set_thread_impersonation_token(", "fn capture_token_groups_input(",
        "fn capture_token_privileges_input(", "fn nt_set_information_token(",
        "fn service_srm_request_reply(", "fn validate_secure_lpc_connect(",
        "fn secure_lpc_client_connect(",
    ] {
        let body = function(handler, declaration);
        assert!(!body.contains("xas_read("), "{declaration} copies through an unprepared alias");
        assert!(body.contains("self.capture_user"), "{declaration} captures through the prepared reader");
    }
    // NtCreateToken has written the handle before its receipt reads it back.
    let create = function(handler, "fn nt_create_token(");
    let insert = create.find("self.insert_granted_token_handle(caller_pid, token, granted, out)")
        .expect("handle insert");
    let receipt = create.find("self.inspect_user::<8>(out)").expect("handle receipt inspect");
    assert!(insert < receipt, "a read after the handle write must not name a page-in");
    // NtSecureConnectPort captures the connection information before its first output.
    let connect = function(handler, "fn secure_lpc_client_connect(");
    let capture = connect.find("self.capture_user_into(conninfo_ptr,").expect("conninfo capture");
    let write = connect.find("self.xas_write_u32(max_message_length_ptr,").expect("output write");
    assert!(capture < write, "a capture after a write could reissue the connect");
}

/// S4b: the file, thread, process, job, registry, wait and delay services capture their inputs
/// through the prepared reader.
#[test]
fn file_thread_process_and_wait_captures_are_prepared() {
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let src = |name: &str| {
        fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../components/ntos-executive/src").join(name),
        )
        .unwrap()
    };
    let (registry, delay, directory, file_set) = (
        src("exec_registry_admission.rs"),
        src("delay_execution_capture.rs"),
        src("exec_directory_query.rs"),
        src("exec_hosted_file_set.rs"),
    );
    for (source, declaration) in [
        (handler, "fn nt_load_key_ex("), (handler, "fn nt_raise_exception("),
        (handler, "fn begin_multiple_object_wait("), (handler, "fn nt_device_io_control_file_service("),
        (handler, "fn nt_lock_file_service("), (handler, "fn nt_unlock_file_service("),
        (handler, "fn nt_set_thread_zero_tls_cell("), (handler, "fn nt_query_information_thread("),
        (handler, "fn nt_set_system_time("), (handler, "fn pnp_control_interface_device_list("),
        (handler, "fn nt_create_job_set("), (handler, "fn nt_set_information_job_object("),
        (handler, "fn capture_buffered_set_information("),
        (handler, "fn capture_set_volume_information("), (handler, "fn nt_create_process_service("),
        (&registry, "fn capture_hosted_registry_publication("),
        (&delay, "fn capture_delay_execution("), (&directory, "fn nt_query_directory_object("),
        (&file_set, "fn set_hosted_file_information("),
    ] {
        let body = function(source, declaration);
        assert!(!body.contains("xas_read("), "{declaration} copies through an unprepared alias");
        assert!(body.contains("self.capture_"), "{declaration} captures through the prepared reader");
    }
    // ThreadZeroTlsCell captures every thread's expansion array before it zeroes a cell.
    let zero = function(handler, "fn nt_set_thread_zero_tls_cell(");
    let last_capture = zero.rfind("self.capture_user_u64(").expect("expansion capture");
    let first_write = zero.find("self.xas_write_u64(").expect("cell write");
    assert!(last_capture < first_write, "a capture after a write could reissue the call");
}

/// S6: reads after dispatch inspect: they never page in or consume a guard. A reissue rewinds
/// by the entry instruction's architectural length and reads no user memory at all, so a
/// trimmed code page can never fail a valid syscall.
#[test]
fn after_dispatch_reads_inspect() {
    let exec = |name: &str| {
        fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../components/ntos-executive/src").join(name),
        )
        .unwrap()
    };
    let nt = exec("executor/syscall_nt.rs");
    let tail = exec("executor/syscall_tail.rs");
    let acquisition = exec("exec_file_acquisition.rs");
    for (name, source, call) in [
        ("syscall_nt", &nt, "nt_syscall_abi::unknown_syscall_retry_ip(resume_ip)"),
        ("syscall_tail", &tail, "nt_syscall_abi::unknown_syscall_retry_ip(resume_ip)"),
        ("file acquisition", &acquisition, "nt_syscall_abi::unknown_syscall_retry_ip(waiter.resume_ip)"),
    ] {
        assert!(source.contains(call), "{name} rewinds by the entry instruction's length");
        assert!(!source.contains("let mut instruction"), "{name} reads the caller's code page");
    }
    assert!(!exec("exec_user_capture.rs").contains("fn syscall_retry_ip("));

    // The ALPC send-ingress trace is deleted; the cited diagnostics inspect.
    assert!(!nt.contains("native-alpc-send-ingress"));
    let trace = exec("native_device_path_trace.rs");
    let attribution = exec("exec_native_io_attribution.rs");
    let handler = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
    let sampler = function(handler, "fn sample_zero_timeout_wait(");
    for (name, source) in [("device-path", trace.as_str()), ("io attribution", attribution.as_str()),
        ("zero-timeout sampler", sampler)] {
        assert!(!source.contains("xas_read("), "{name} reads through an unprepared alias");
        assert!(source.contains("inspect_user"), "{name} inspects after dispatch");
    }
}
