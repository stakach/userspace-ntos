//! START must own its PnP invocation before a hosted provider can reenter the I/O Manager.
//! Its backend pump must also be able to hand nested File work to a root-owned child step.
//!
//! The detached I/O Manager contract is exercised by the `nt-io-manager` unit tests in
//! `tests/detached_external_pnp.rs`. These checks bind that contract to the
//! native START path. They deliberately leave the enclosed dispatch wait policy intact.

use syn::visit::{self, Visit};

const DRIVER: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const BACKEND: &str = include_str!("../../../components/ntos-executive/src/hosted_backend_pumps.rs");

fn native_function(source: &str, signature: &str) -> syn::ItemFn {
    let start = source.find(signature).expect("native function entry");
    let end = source[start..].find("\n}\n").expect("native function end") + start + 2;
    syn::parse_str(&source[start..end]).expect("complete native function AST")
}

fn native_impl_function(source: &str, signature: &str) -> syn::ImplItemFn {
    let start = source.find(signature).expect("native method entry");
    let end = source[start..].find("\n    }\n").expect("native method end") + start + 6;
    syn::parse_str(&source[start..end]).expect("complete native method AST")
}

#[derive(Default)]
struct Calls {
    methods: Vec<String>,
    functions: Vec<String>,
    paths: Vec<String>,
}

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(last) = expression.path.segments.last() {
            self.paths.push(last.ident.to_string());
        }
        visit::visit_expr_path(self, expression);
    }

    fn visit_expr_method_call(&mut self, expression: &'ast syn::ExprMethodCall) {
        self.methods.push(expression.method.to_string());
        visit::visit_expr_method_call(self, expression);
    }

    fn visit_expr_call(&mut self, expression: &'ast syn::ExprCall) {
        if let syn::Expr::Path(path) = expression.func.as_ref() {
            if let Some(last) = path.path.segments.last() {
                self.functions.push(last.ident.to_string());
            }
        }
        visit::visit_expr_call(self, expression);
    }
}

fn calls(function: &syn::ItemFn) -> Calls {
    let mut calls = Calls::default();
    calls.visit_item_fn(function);
    calls
}

#[test]
fn start_detaches_its_exact_pnp_invocation_before_backend_entry() {
    let start = native_function(DRIVER, "unsafe fn dispatch_prepared_hosted_pnp_start(");
    let calls = calls(&start);
    assert!(calls.methods.iter().any(|call| call == "begin_prepared_external_pnp"),
        "START must move the prepared PnP IRP and payload out of the I/O Manager before provider entry");
    assert!(calls.methods.iter().any(|call| call == "invoke"),
        "the detached invocation, not a borrowed manager, must enter the provider");
    assert!(calls.methods.iter().any(|call| call == "finish_external_pnp"),
        "START must reconcile the returned invocation with its exact I/O Manager owner");
    assert!(!calls.methods.iter().any(|call| call == "dispatch_prepared_external_pnp"),
        "the combined adapter holds the manager borrow across reentrant nested File work");
    assert!(calls.functions.iter().any(|call| call == "retain_hosted_detached_pnp_owner"),
        "a nonterminal START must retain its invocation and payload in its PnP transaction");
}

#[test]
fn start_backend_can_retain_a_nested_child_handoff_before_provider_entry() {
    let backend = native_function(BACKEND, "pub(super) unsafe fn dispatch_exact_child_work(");
    let backend_calls = calls(&backend);
    assert!(backend_calls.functions.iter().any(|call| call == "dispatch_irp_for_instance_exact_suspend_aware"),
        "START's kept backend pump needs a child-work-capable entry; Retained alone runs nested CREATE inline");
    let dispatch = native_impl_function(DRIVER, "fn dispatch_pnp_irp(");
    let mut dispatch_calls = Calls::default();
    dispatch_calls.visit_impl_item_fn(&dispatch);
    assert!(dispatch_calls.paths.iter().any(|path| path == "dispatch_exact_child_work"),
        "the hosted PnP START path must select the child-work-capable backend");
}
