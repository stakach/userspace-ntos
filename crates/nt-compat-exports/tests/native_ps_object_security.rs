//! Every production Process/Thread creation inserts its creator-assigned descriptor
//! (PspCreateProcess/PspCreateThread's ObInsertObject) before the object can be published.
use syn::visit::Visit;

fn source(file: &str) -> syn::File {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src")
        .join(file);
    syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap()
}

/// The body of a free or inherent function named `name`.
fn function(file: &str, name: &str) -> syn::Block {
    source(file)
        .items
        .into_iter()
        .find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == name => Some(*function.block),
            syn::Item::Impl(implementation) => {
                implementation
                    .items
                    .into_iter()
                    .find_map(|item| match item {
                        syn::ImplItem::Fn(function) if function.sig.ident == name => {
                            Some(function.block)
                        }
                        _ => None,
                    })
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("{file:?} defines {name}"))
}

/// Each call in source order with every identifier named by its arguments.
#[derive(Default)]
struct Calls(Vec<(String, Vec<String>)>);

#[derive(Default)]
struct Names(Vec<String>);
impl<'ast> Visit<'ast> for Names {
    fn visit_ident(&mut self, ident: &'ast syn::Ident) {
        self.0.push(ident.to_string());
    }
}

fn names<'ast>(args: impl IntoIterator<Item = &'ast syn::Expr>) -> Vec<String> {
    let mut names = Names::default();
    for arg in args {
        names.visit_expr(arg);
    }
    names.0
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push((call.method.to_string(), names(&call.args)));
        syn::visit::visit_expr_method_call(self, call);
    }
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = &*call.func {
            if let Some(segment) = path.path.segments.last() {
                self.0.push((segment.ident.to_string(), names(&call.args)));
            }
        }
        syn::visit::visit_expr_call(self, call);
    }
}

fn calls(file: &str, name: &str) -> Vec<(String, Vec<String>)> {
    let mut calls = Calls::default();
    calls.visit_block(&function(file, name));
    calls.0
}

fn position(calls: &[(String, Vec<String>)], name: &str) -> usize {
    calls
        .iter()
        .position(|(call, _)| call == name)
        .unwrap_or_else(|| panic!("calls {name}"))
}

fn args<'a>(calls: &'a [(String, Vec<String>)], name: &str) -> &'a [String] {
    &calls[position(calls, name)].1
}

fn ordered(calls: &[(String, Vec<String>)], names: &[&str]) {
    let positions: Vec<_> = names.iter().map(|name| position(calls, name)).collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "expected {names:?} in order, found positions {positions:?}"
    );
}

#[test]
fn created_ps_objects_take_the_calling_threads_subject() {
    let process = calls(
        "exec_ps_object_security.rs",
        "assign_created_process_security",
    );
    assert!(args(&process, "assign_process_object_security").contains(&"parent".into()));
    ordered(
        &process,
        &[
            "calling_thread",
            "assign_process_object_security",
            "assign_thread_object_security",
        ],
    );
    let thread = calls(
        "exec_ps_object_security.rs",
        "assign_created_thread_security",
    );
    ordered(
        &thread,
        &["calling_thread", "assign_thread_object_security"],
    );
    let caller = calls("exec_ps_object_security.rs", "calling_thread");
    assert!(caller
        .iter()
        .any(|(_, args)| args.contains(&"current_tid".into())));
}

#[test]
fn hosted_process_creation_inserts_both_descriptors_before_publication() {
    let calls = calls("exec_handler.rs", "allocate_hosted_process_slot");
    ordered(
        &calls,
        &[
            "assign_created_process_security",
            "create_process_with_job_policy",
            "insert_process_security",
            "create_thread",
            "insert_thread_security",
            "register_hosted_process_identity",
        ],
    );
}

#[test]
fn hosted_thread_creation_inserts_its_descriptor_and_maps_handle_access() {
    let calls = calls("exec_handler.rs", "prepare_hosted_thread_publication");
    ordered(
        &calls,
        &[
            "assign_created_thread_security",
            "prepare_fresh_hosted_thread",
            "prepare_thread_activation",
            "insert_thread_security",
            "bind_reserved_handle",
        ],
    );
    assert!(args(&calls, "bind_reserved_handle").contains(&"map_thread_access".into()));
}

#[test]
fn initial_thread_handle_access_maps_generic_rights() {
    let calls = calls(
        "initial_thread_creation.rs",
        "finish_foreign_initial_thread",
    );
    assert!(args(&calls, "bind_reserved_handle").contains(&"map_thread_access".into()));
}

#[test]
fn boot_seeds_insert_system_created_descriptors() {
    let calls = calls("ps_bootstrap.rs", "seed_processes");
    ordered(
        &calls,
        &[
            "assign_process_object_security",
            "create_process",
            "insert_process_security",
            "assign_thread_object_security",
            "create_thread",
            "insert_thread_security",
        ],
    );
    assert!(args(&calls, "assign_process_object_security").contains(&"thread_id".into()));
    assert!(args(&calls, "assign_thread_object_security").contains(&"process_id".into()));
}

#[test]
fn system_threads_insert_the_system_processs_descriptor() {
    let calls = calls("hosted_thread_resources.rs", "initialize_actor");
    ordered(
        &calls,
        &[
            "assign_thread_object_security",
            "create_thread",
            "insert_thread_security",
            "prepare_thread",
            "publish_system_worker",
        ],
    );
    assert!(args(&calls, "assign_thread_object_security").contains(&"process_id".into()));
}

/// NtOpenProcess/NtOpenThread: ObOpenObjectByPointer checks the caller's access to the resolved
/// target before the handle exists, and the handle carries exactly the granted access.
#[test]
fn ps_opens_authorize_the_target_before_inserting_the_granted_access() {
    for (open, service, target, mapping) in [
        (
            "open_process_captured",
            "nt_open_process",
            "Process",
            "map_process_access",
        ),
        (
            "open_thread_captured",
            "nt_open_thread",
            "Thread",
            "map_thread_access",
        ),
    ] {
        let opened = calls("exec_handler.rs", open);
        ordered(&opened, &["authorize_ps_open", "insert_opened_handle"]);
        let authorize = args(&opened, "authorize_ps_open");
        assert!(
            authorize.contains(&target.into()),
            "{open} names its {target}"
        );
        assert!(
            authorize.contains(&"previous_mode".into()),
            "{open} passes PreviousMode"
        );
        let insert = args(&opened, "insert_opened_handle");
        assert!(
            insert.contains(&"granted_access".into()),
            "{open} inserts the grant"
        );
        assert!(
            opened.iter().all(|(call, _)| call != mapping),
            "{open} calls {mapping}"
        );
        let service = calls("exec_handler.rs", service);
        assert!(args(&service, open).contains(&"previous_mode".into()));
    }
}

/// NtGetNextProcess/NtGetNextThread open only what the caller may open, with the same check.
#[test]
fn iteration_checks_each_object_before_opening_it() {
    for service in ["nt_get_next_process", "nt_get_next_thread"] {
        let source = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../components/ntos-executive/src/exec_next_object.rs"),
        )
        .unwrap();
        let body = source.split(&format!("fn {service}(")).nth(1).unwrap();
        let check = body.find("check_ps_open(").unwrap();
        let granted = body.find("access.granted()").unwrap();
        let insert = body.find("insert_opened_handle(").unwrap();
        assert!(check < granted && granted < insert, "{service}");
    }
}

#[test]
fn ps_open_checks_the_calling_threads_subject_and_traces_denials() {
    let check = calls("exec_ps_object_security.rs", "check_ps_open");
    assert!(args(&check, "native_handle_caller").contains(&"previous_mode".into()));
    ordered(&check, &["native_handle_caller", "authorize_process_object_open"]);
    ordered(&check, &["native_handle_caller", "authorize_thread_object_open"]);
    let calls = calls("exec_ps_object_security.rs", "authorize_ps_open");
    ordered(&calls, &["check_ps_open", "trace_access_denied"]);
    let trace = args(&calls, "trace_access_denied");
    for name in ["desired_access", "granted_access", "status"] {
        assert!(trace.contains(&name.into()), "trace reports {name}");
    }
}

#[test]
fn diagnostic_open_runs_as_a_user_mode_smss_thread() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../components/ntos-executive/src/diag/post_loop.rs"),
    )
    .unwrap();
    let open = source.find("open_process_captured(").unwrap();
    let call = &source[open..open + 400];
    assert!(call.contains("nt_syscall::ProcessorMode::UserMode"));
    assert!(source[..open].contains("main_thread(smss_pid)"));
}

/// Any other process is created by a program that runs. One seeded here would stay in every process
/// list without ever running.
#[test]
fn the_kernel_seeds_only_the_session_manager() {
    let seed = function("ps_bootstrap.rs", "seed_processes");
    assert!(
        !seed.stmts.iter().any(|stmt| matches!(
            stmt,
            syn::Stmt::Expr(syn::Expr::ForLoop(_), _)
        )),
        "one process needs no loop"
    );
    let calls = calls("ps_bootstrap.rs", "seed_processes");
    let count = |name: &str| calls.iter().filter(|(called, _)| called == name).count();
    assert_eq!(count("smss_bootstrap_image"), 1);
    assert_eq!(count("create_process"), 1);
    assert_eq!(count("create_thread"), 1);
}

#[test]
fn the_process_open_self_test_finds_a_running_subsystem_process() {
    let source = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../components/ntos-executive/src/diag/post_loop.rs"),
    )
    .unwrap();
    assert!(!source.contains("pm_pid_for_pi(1)"), "slot 1 never holds a process");
    assert!(source.contains("HostedProcessRole::Win32Subsystem"));
}
