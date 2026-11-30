//! An entered monitor-enumeration IOCTL keeps its original Work and source
//! array while a suspended win32k lane holds the projection pool lock.
//! The physical held-lock allocator is exercised by native_root_image_allocation_atomic.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const SOURCE: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_source_ioctl.rs");

fn method(name: &str) -> syn::ImplItemFn {
    syn::parse_file(SOURCE).expect("source IOCTL parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(block) if matches!(block.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == "Work")) => Some(block),
            _ => None,
        }).flat_map(|block| block.items)
        .find_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        }).unwrap_or_else(|| panic!("missing Work::{name}"))
}

fn function(name: &str) -> syn::ItemFn {
    syn::parse_file(SOURCE).expect("source IOCTL parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        }).unwrap_or_else(|| panic!("missing {name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            if let Some(part) = path.path.segments.last() {
                self.0.push(part.ident.to_string());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

#[derive(Default)]
struct Names(Vec<String>);

impl<'ast> Visit<'ast> for Names {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(part) = path.segments.last() {
            self.0.push(part.ident.to_string());
        }
        visit::visit_path(self, path);
    }

    fn visit_expr_field(&mut self, field: &'ast syn::ExprField) {
        if let syn::Member::Named(name) = &field.member {
            self.0.push(name.to_string());
        }
        visit::visit_expr_field(self, field);
    }
}

struct Matches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for Matches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        self.0.push(expression.clone());
        visit::visit_expr_match(self, expression);
    }
}

fn projection_match(project: &syn::ImplItemFn) -> syn::ExprMatch {
    let mut matches = Matches(Vec::new());
    matches.visit_impl_item_fn(project);
    matches.0.into_iter().find(|expression| {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        calls.0.iter().any(|name| name == "try_ensure_projection")
    }).expect("typed one-attempt PDO projection decision")
}

fn arm<'a>(projection: &'a syn::ExprMatch, name: &str) -> &'a syn::Arm {
    projection.arms.iter().find(|arm| {
        let mut names = Names::default();
        names.visit_pat(&arm.pat);
        names.0.iter().any(|part| part == name)
    }).unwrap_or_else(|| panic!("missing projection {name} outcome"))
}

#[test]
fn monitor_projection_busy_preserves_exact_work_source_and_reply() {
    let work = syn::parse_file(SOURCE).expect("source IOCTL parses").items.into_iter()
        .find_map(|item| match item {
            Item::Struct(row) if row.ident == "Work" => Some(row),
            _ => None,
        }).expect("retained source IOCTL Work");
    for field in ["route", "dispatch", "reply", "token", "target", "terminal",
        "output", "monitor_source", "monitor_transfer", "monitor_projected"] {
        assert!(work.fields.iter().any(|member|
            member.ident.as_ref().is_some_and(|ident| ident == field)),
            "Busy must keep the exact {field} owner");
    }
    let project = method("project_monitor_array");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&project);
    assert!(calls.0.iter().any(|name| name == "try_ensure_projection"),
        "root must attempt one typed allocation while the component is suspended");
    assert!(!calls.0.iter().any(|name| name == "ensure_projection"),
        "the compatibility wrapper spins on Busy and cannot run in retained IOCTL Work");
    let projection = projection_match(&project);
    let busy = arm(&projection, "BusyNoEffect");
    let mut names = Names::default();
    names.visit_expr(&busy.body);
    for effect in ["terminal", "output", "monitor_source", "monitor_transfer",
        "monitor_projected", "reply_entered", "indeterminate", "quarantine",
        "reference_hosted_device_pointer", "deliver_terminal", "wake_service"] {
        assert!(!names.0.iter().any(|name| name == effect),
            "pre-effect Busy cannot mutate or consume {effect}");
    }
    assert!(matches!(busy.body.as_ref(), Expr::Return(value)
        if matches!(value.expr.as_deref(), Some(Expr::Lit(literal))
            if matches!(&literal.lit, syn::Lit::Bool(boolean) if !boolean.value))),
        "Busy must yield the same Work for a later one-attempt projection");
    let uncertain = arm(&projection, "Indeterminate");
    let mut names = Names::default();
    names.visit_expr(&uncertain.body);
    let mut calls = Calls::default();
    calls.visit_expr(&uncertain.body);
    assert!(calls.0.iter().any(|name| name == "quarantine")
        && names.0.iter().any(|name| name == "indeterminate"),
        "entered or uncertain projection effects cannot be replayed as Busy");
}

#[test]
fn projection_retry_precedes_reference_and_terminal_publication() {
    let project = method("project_monitor_array");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&project);
    let position = |name: &str| calls.0.iter().position(|call| call == name)
        .unwrap_or_else(|| panic!("missing monitor projection step {name}"));
    assert!(position("try_ensure_projection") < position("reference_hosted_device_pointer"),
        "Busy must occur before caller-reference ledger acquisition");
    assert_eq!(calls.0.iter().filter(|name| *name == "capture_hosted_video_monitor_array").count(), 1,
        "the provider source is captured once and retained across Busy");
    let capture = method("capture_output");
    let mut capture_calls = Calls::default();
    capture_calls.visit_impl_item_fn(&capture);
    assert!(capture_calls.0.iter().any(|name| name == "project_monitor_array"),
        "projection is part of retained terminal preparation");
    let advance = method("advance");
    let mut advance_calls = Calls::default();
    advance_calls.visit_impl_item_fn(&advance);
    assert!(advance_calls.0.iter().any(|name| name == "capture_output"),
        "the same entered IOCTL Work resumes terminal preparation after pool release");
    let redrive = function("redrive_one");
    let mut redrive_calls = Calls::default();
    redrive_calls.visit_item_fn(&redrive);
    assert!(redrive_calls.0.iter().any(|name| name == "advance")
        && redrive_calls.0.iter().any(|name| name == "Some"),
        "a Busy result must reinsert the same Work rather than lose the original Reply");
}
