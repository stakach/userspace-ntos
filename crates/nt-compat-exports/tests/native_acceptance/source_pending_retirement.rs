use syn::{visit::Visit, Expr, ImplItem, Item};

fn source(name: &str) -> syn::File {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src").join(name);
    syn::parse_file(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[derive(Default)]
struct Calls(Vec<String>, Vec<(String, Vec<Expr>)>);
impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = &*call.func {
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        syn::visit::visit_expr_call(self, call);
    }
    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        self.1.push((call.method.to_string(), call.args.iter().cloned().collect()));
        syn::visit::visit_expr_method_call(self, call);
    }
}

fn inspected_calls(file: &syn::File, name: &str) -> Calls {
    let mut calls = Calls::default();
    for item in &file.items {
        match item {
            Item::Fn(function) if function.sig.ident == name => calls.visit_block(&function.block),
            Item::Impl(implementation) => {
                for item in &implementation.items {
                    if let ImplItem::Fn(function) = item {
                        if function.sig.ident == name { calls.visit_block(&function.block); }
                    }
                }
            }
            _ => {}
        }
    }
    calls
}

fn calls(file: &syn::File, name: &str) -> Vec<String> {
    inspected_calls(file, name).0
}

fn expression(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(paren) => expression(&paren.expr),
        _ => expr,
    }
}

#[test]
fn caller_completion_proof_is_exact_canonical_node_not_driver_free_request() {
    let ledger = source("hosted_source_irp_ledger.rs");
    let wrapper = calls(&ledger, "caller_terminal_ready");
    assert!(wrapper.iter().any(|name| name == "caller_terminal_ready_unlocked"));
    let functions = calls(&ledger, "caller_terminal_ready_unlocked");
    assert!(functions.iter().any(|name| name == "projected_node"),
        "caller terminal proof must validate retained node generation and canonical identity");
    assert!(functions.iter().any(|name| name == "completed"),
        "caller terminal proof must observe the published completion record");
    assert!(!functions.iter().any(|name| name == "deferred_free_requested"));
    let shared = calls(&source("hosted_file_forward_source.rs"), "completion_finished");
    assert!(shared.iter().any(|name| name == "caller_terminal_ready"),
        "must distinguish authentic Caller completion from driver free intent");
    assert!(calls(&source("hosted_read_capture.rs"), "completion_finished")
        .iter().any(|name| name == "completion_finished"), "READ uses the shared proof");
}

#[test]
fn pending_only_work_release_uses_exact_terminal_finalizer() {
    // READ keeps its own pin for the IRQ path; the other kinds share one.
    for (file, name) in [
        ("hosted_read_capture.rs", "release_owned"),
        ("hosted_file_forward_source.rs", "release"),
    ] {
        let released = calls(&source(file), name);
        for required in ["release_pending_terminal", "unpin"] {
            assert!(released.iter().any(|name| name == required),
                "{file} must keep pending retirement separate from a bare unpin: {required}");
        }
    }
    let work = source("hosted_file_forward_work.rs");
    let functions = inspected_calls(&work, "retire_after_terminal");
    let argument = &functions.1.iter().find(|(name, _)| name == "release_source")
        .expect("terminal retirement must release its exact source").1[0];
    let Expr::Binary(guard) = expression(argument) else { panic!("guarded finalizer"); };
    assert!(matches!(guard.op, syn::BinOp::And(_)));
    assert!(matches!(expression(&guard.right), Expr::Unary(not)
        if matches!(not.op, syn::UnOp::Not(_))
            && matches!(expression(&not.expr), Expr::Path(path) if path.path.is_ident("stopped"))));
    let Expr::Binary(ownership) = expression(&guard.left) else { panic!("pending or held ownership"); };
    assert!(matches!(ownership.op, syn::BinOp::Or(_)));
    for (call, name) in [(&ownership.left, "pending"), (&ownership.right, "inline_held")] {
        assert!(matches!(expression(call), Expr::MethodCall(method)
            if method.method == name && method.args.is_empty()), "{name}");
    }
    let finalizer = inspected_calls(&work, "release_source");
    let argument = &finalizer.1.iter().find(|(name, _)| name == "release")
        .expect("the source must be released").1[0];
    assert!(matches!(expression(argument), Expr::Path(path) if path.path.is_ident("pending_terminal")));
}
