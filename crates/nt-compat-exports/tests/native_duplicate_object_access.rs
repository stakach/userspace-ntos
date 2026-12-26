//! #737 PR 3: NtDuplicateObject follows ReactOS `ob/obhandle.c`.
//!
//! - `NtDuplicateObject` (:3442) references both process handles with `PROCESS_DUP_HANDLE`,
//!   and an invalid source fails before any close-only handling.
//! - `ObDuplicateObject` (:2386-2441) checks a widened request by the source object's type.
//! - There is no CSR-client source recovery: BaseSrv names CSR's own real process handle
//!   (`basesrv/proc.c:94,108,250`).
//!
//! The access policy itself is tested in `nt-security` (`duplicate_access_tests.rs`) and
//! `nt-user-host` (`ps_object_security_tests.rs`).

const DUPLICATE: &str =
    include_str!("../../../components/ntos-executive/src/exec_duplicate_object.rs");
const HANDLER: &str = include_str!("../../../components/ntos-executive/src/exec_handler.rs");
const MAIN: &str = include_str!("../../../components/ntos-executive/src/main.rs");
const SYSCALL: &str = include_str!("../../../components/ntos-executive/src/executor/syscall.rs");

fn body<'a>(source: &'a str, signature: &str) -> &'a str {
    let start = source.split_once(signature).unwrap().1;
    start.split_once("\n    }\n").unwrap().0
}

/// Source text without whitespace, so pins survive rustfmt line breaks.
fn squash(source: &str) -> String {
    source.split_whitespace().collect()
}

#[test]
fn both_process_handles_need_dup_handle_and_the_source_is_resolved_first() {
    assert!(HANDLER.contains(
        "NativeService::NtDuplicateObject => self.nt_duplicate_object(args, ctx.previous_mode)"
    ));
    let nt = squash(body(DUPLICATE, "pub(super) fn nt_duplicate_object("));
    let source = nt
        .find("self.pm.resolve_process_handle(caller,args[0],dup_access)")
        .expect("the source process handle is referenced with PROCESS_DUP_HANDLE");
    let target = nt
        .find(&squash("match args[2] { 0 => None, handle => self.pm.resolve_process_handle(caller, handle, dup_access).ok(), }"))
        .expect("the target process handle is referenced with PROCESS_DUP_HANDLE");
    let no_target = nt.find(&squash("None if options & DUPLICATE_CLOSE_SOURCE != 0")).unwrap();
    assert!(source < target && target < no_target);
    let early = nt.matches(&squash("Err(status) => return status,")).count();
    assert_eq!(early, 1, "only the source fails early");
    assert!(DUPLICATE.contains("const PROCESS_DUP_HANDLE: u32 = 0x0040;"));
    // ObReferenceObjectByHandle skips the access check for a kernel caller.
    assert!(nt.contains(&squash("nt_syscall::ProcessorMode::KernelMode => 0,")));
}

#[test]
fn the_csr_client_source_fallback_is_gone() {
    for source in [DUPLICATE, HANDLER, MAIN, SYSCALL] {
        for name in [
            "csr_client_source_pid_for_handle",
            "duplicate_process_handle_with_request_source",
            "CSR_DUPLICATE_CLIENT_SOURCE_TRACE_N",
            "current_server_client_pid",
            "[csr-duplicate]",
        ] {
            assert!(!source.contains(name), "{name} is still present");
        }
    }
}

#[test]
fn a_widened_duplicate_is_decided_by_its_source_type_before_the_handle_exists() {
    let duplicate = body(DUPLICATE, "fn duplicate_process_handle_with_access(");
    let access = duplicate.find("self.duplicate_target_access(").unwrap();
    let insert = duplicate.find("self.insert_process_handle(").unwrap();
    assert!(access < insert, "the access is decided before the target handle exists");

    let decide = body(DUPLICATE, "fn duplicate_target_access(");
    // Classification never fails an unwidened duplicate; a widened one needs the descriptor.
    let widened = decide.find("let Some(security) = widened else").unwrap();
    let authorize = decide.find("self.authorize_widened_duplicate(").unwrap();
    assert!(authorize > widened);
    assert!(decide.contains("nt_security::duplicate_access(&security, source_access, desired)"));
    // Every widened outcome, including a lookup or subject failure, is traced before it returns.
    let trace = decide.find("self.trace_duplicate_widened(").unwrap();
    assert!(authorize < trace && trace < decide.find("let result = result?;").unwrap());
    let widened = body(DUPLICATE, "fn authorize_widened_duplicate(");
    let transpose = widened.find("security.transpose()?").unwrap();
    let fixed = widened.find("nt_security::duplicate_widening_without_subject(").unwrap();
    let capture = widened.find("self.native_handle_caller(previous_mode)?").unwrap();
    assert!(transpose < fixed && fixed < capture, "only a descriptor check captures the subject");
    assert!(widened.contains("authorize_duplicate_object_widening("));

    let classify = body(DUPLICATE, "fn duplicate_security(");
    for arm in [
        "HandleObject::Process(pid) => DuplicateSecurity::Process(",
        "HandleObject::Thread(tid) => DuplicateSecurity::Thread(",
        "HandleObject::ObjectDirectory(directory) => DuplicateSecurity::Directory(",
        "HandleObject::Section(section) => {",
        "return self.image_section_security(image);",
        "match self.named_data_section_descriptor(section) {",
        "Some(descriptor) => DuplicateSecurity::Section(Ok(descriptor)),",
        "HandleObject::RegistryKey(_) => DuplicateSecurity::Key,",
    ] {
        assert!(classify.contains(arm), "missing classification {arm}");
    }
    for file in ["File(_)", "RoutedFile { .. }", "DiskFile { .. }", "OverlayFile(_)"] {
        assert!(classify.contains(file), "{file} is a File-type object");
    }
    // Every other type is Unassessed until #753 assigns it a descriptor.
    assert!(classify.contains("_ => DuplicateSecurity::Unassessed,"));
}

#[test]
fn widened_duplicates_are_traced_and_counted_per_boot() {
    let trace = body(DUPLICATE, "fn trace_duplicate_widened(");
    assert!(trace.contains("[duplicate-widened] type="));
    for field in [" source=0x", " target=0x", " status=0x", " pid=", " target-pid="] {
        assert!(trace.contains(field), "trace misses {field}");
    }
    assert!(trace.contains("< WIDENED_TRACE_CAP"));
    assert!(DUPLICATE.contains("[census] duplicate-widened"));
    assert!(MAIN.contains("exec_handler::print_duplicate_widened_census();"));
}

#[test]
fn a_missing_or_unresolved_target_is_reactos_no_target_handling() {
    let nt = squash(body(DUPLICATE, "pub(super) fn nt_duplicate_object("));
    // NtDuplicateObject (:3467-3478) stores NULL in *TargetHandle before referencing anything.
    let cleared = nt
        .find(&squash("if args[3] != 0 && !unsafe { self.xas_write_u64(args[3], 0) }"))
        .expect("TargetHandle is cleared first");
    assert!(cleared < nt.find("self.pm.resolve_process_handle(caller,args[0]").unwrap());
    // ObDuplicateObject with no target (:2297-2318): the source handle is referenced, then
    // DUPLICATE_CLOSE_SOURCE closes it and succeeds; otherwise STATUS_INVALID_PARAMETER.
    // An invalid source is reported before the missing target.
    let source = nt.find("letsource=self.pm.duplicate_source(source_pid,").unwrap();
    let no_target = nt
        .find(&squash("None if options & DUPLICATE_CLOSE_SOURCE != 0 => source.map(|_| None),"))
        .unwrap();
    assert!(source < no_target);
    assert!(nt.contains(&squash("None => source.and(Err(STATUS_INVALID_PARAMETER)),")));
    assert!(!nt.contains("args[2]==0"), "TargetProcessHandle 0 is not a separate path");
    // TargetHandle is optional; a write fault closes the new handle.
    assert!(nt.contains(&squash("Ok(Some(handle)) if args[3] != 0 =>")));
}
