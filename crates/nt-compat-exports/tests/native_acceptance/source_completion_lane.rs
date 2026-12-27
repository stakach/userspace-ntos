use syn::{visit::Visit, Expr, Item};

fn lane_source() -> syn::File {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src/hosted_source_completion_lane.rs");
    let source = std::fs::read_to_string(path)
        .expect("pending source completion needs its own retained ordinary execution lane");
    syn::parse_file(&source).unwrap()
}

#[derive(Default)]
struct Calls(Vec<String>);
impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = &*call.func {
            self.0
                .push(path.path.segments.last().unwrap().ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }
}

fn fields(source: &syn::File, name: &str) -> Vec<(String, String)> {
    let record = source
        .items
        .iter()
        .find_map(|item| match item {
            Item::Struct(record) if record.ident == name => Some(record),
            _ => None,
        })
        .expect("typed completion execution receipt");
    record
        .fields
        .iter()
        .filter_map(|field| {
            let syn::Type::Path(ty) = &field.ty else {
                return None;
            };
            Some((
                field.ident.as_ref().unwrap().to_string(),
                ty.path.segments.last().unwrap().ident.to_string(),
            ))
        })
        .collect()
}

#[test]
fn source_completion_uses_independent_initialized_domain_lane() {
    let source = lane_source();
    let mut calls = Calls::default();
    calls.visit_file(&source);
    assert!(
        calls
            .0
            .iter()
            .any(|call| call == "component_dispatch_loop_with_ready"),
        "secondary lane must enter the initialized persistent loop without rerunning DriverEntry"
    );
    assert!(
        calls.0.iter().any(|call| call == "enroll_completion"),
        "completion execution must have its own canonical worker/physical ingress receipt"
    );
    if calls
        .0
        .iter()
        .any(|call| call == "spawn_hosted_driver_worker_thread_with_shared_bank")
    {
        let driver = syn::parse_file(include_str!(
            "../../../../components/ntos-executive/src/driver_launch.rs"
        ))
        .unwrap();
        let worker = driver
            .items
            .iter()
            .find_map(|item| match item {
                Item::Fn(function)
                    if function.sig.ident
                        == "spawn_hosted_driver_worker_thread_with_shared_bank" =>
                {
                    Some(function)
                }
                _ => None,
            })
            .unwrap();
        let mut worker_calls = Calls::default();
        worker_calls.visit_item_fn(worker);
        assert!(worker_calls.0.iter().any(|call| call == "initialize_actor"));
        let wrapper = driver
            .items
            .iter()
            .find_map(|item| match item {
                Item::Fn(function) if function.sig.ident == "spawn_hosted_driver_worker_thread" => {
                    Some(function)
                }
                _ => None,
            })
            .unwrap();
        let Some(syn::Stmt::Expr(Expr::Call(call), None)) = wrapper.block.stmts.last() else {
            panic!("ordinary workers must delegate to the same factory");
        };
        assert!(matches!(&*call.func, Expr::Path(path)
            if path.path.segments.last().unwrap().ident == "spawn_hosted_driver_worker_thread_with_shared_bank"));
        assert!(
            matches!(call.args.last(), Some(Expr::Path(path))
            if path.path.is_ident("None")),
            "ordinary workers do not acquire an extra bank"
        );
    } else {
        assert!(
            calls.0.iter().any(|call| call == "initialize_actor"),
            "completion callbacks require a retained canonical kernel execution thread"
        );
    }
    assert!(!calls.0.iter().any(|call| call == "primary_route" || call == "enroll_interrupt"
        || call == "component_main"),
        "a source primary can itself wait for completion; neither it nor the IRQ lane is an ordinary completion worker");
    let lane = fields(&source, "SourceCompletionLane");
    for (name, ty) in [("domain", "HostedDomainIdentity"), ("pml4", "u64")] {
        assert!(
            lane.iter().any(|field| field.0 == name && field.1 == ty),
            "completion lane retains exact {name}, not a driver ordinal alone"
        );
    }
}

#[test]
fn completion_command_retains_source_identity_without_second_terminal_owner() {
    let source = lane_source();
    let command = fields(&source, "SourceCompletionCommand");
    for (name, ty) in [
        ("ticket", "SourceIrpTicket"),
        ("allocation", "SourceIrpAllocation"),
        ("token", "u64"),
    ] {
        assert!(
            command.iter().any(|field| field.0 == name && field.1 == ty),
            "completion command must bind exact {name} before native execution"
        );
    }
    let execute = source
        .items
        .iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == "execute" => Some(function),
            _ => None,
        })
        .expect("fixed source-local completion entry");
    let mut calls = Calls::default();
    calls.visit_item_fn(execute);
    assert_eq!(
        calls
            .0
            .iter()
            .filter(|call| *call == "complete_hosted_irp")
            .count(),
        1,
        "the existing native unwinder remains the sole completion routine engine"
    );
    for forbidden in [
        "call_hosted_pe",
        "run_irp",
        "dispatch_irp_for_instance_exact",
    ] {
        assert!(
            !calls.0.iter().any(|call| call == forbidden),
            "a completion command cannot become arbitrary driver dispatch: {forbidden}"
        );
    }
    let lane = fields(&source, "SourceCompletionLane");
    for forbidden in [
        "SourceLease",
        "ReadSourceLease",
        "RetainedReadForward",
        "RetainedFlushForward",
        "RetainedQueryInformationForward",
    ] {
        assert!(
            !lane.iter().any(|field| field.1 == forbidden),
            "Work retains the source/terminal owner; the lane owns execution only"
        );
    }
}

#[test]
fn completion_bank_is_part_of_the_worker_construction_not_an_append_after_sealing() {
    let source = lane_source();
    let construct = source
        .items
        .iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == "construct" => Some(function),
            _ => None,
        })
        .expect("completion worker construction");
    let mut calls = Calls::default();
    calls.visit_item_fn(construct);
    for forbidden in ["root", "mapping", "page_map_r"] {
        assert!(!calls.0.iter().any(|name| name == forbidden),
            "the shared worker factory seals its resource owner; the completion bank must be captured and mapped inside that transaction, not appended through {forbidden}");
    }
}

/// The first slice captured the job's requestor, and the owner keeps it until the job completes.
/// A later slice proves that exact row. A second capture is refused, which would leave the lane
/// resumed with nothing to receive on it (KVM 52044831330).
#[test]
fn a_resumed_slice_proves_its_retained_requestor_before_the_lane_runs() {
    let source = lane_source();
    let calls = |name: &str| {
        let function = source.items.iter().find_map(|item| match item {
            syn::Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        });
        let mut visitor = Calls::default();
        visitor.visit_item_fn(function.unwrap_or_else(|| panic!("{name}")));
        visitor.0
    };
    let position = |calls: &[String], name: &str| calls.iter().position(|call| call == name);

    for name in ["poll", "resume_scheduler_yield"] {
        let calls = calls(name);
        assert_eq!(position(&calls, "registry_caller"), None, "{name} captures a requestor again");
        assert!(position(&calls, "retained_requestor").is_some(), "{name}: {calls:?}");
    }
    let calls = calls("poll");
    assert!(position(&calls, "retained_requestor") < position(&calls, "resume_service"));
}
