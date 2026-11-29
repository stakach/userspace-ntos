//! A root Call may reach the routed GDI image service while its provider lane holds the
//! physical pool lock. The root must own that Call and Reply before reading the packet;
//! a lock Busy is a retained no-effect retry, never a terminal invalid packet.

use syn::{
    visit::{self, Visit},
    Expr, ImplItem, Item, Member, Type,
};

const SOURCE: &str =
    include_str!("../../../components/ntos-executive/src/gdi_routed_image_work.rs");

fn native_file() -> syn::File {
    syn::parse_file(SOURCE).expect("routed GDI image source parses")
}

fn function<'a>(file: &'a syn::File, name: &str) -> &'a syn::ItemFn {
    file.items
        .iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing routed GDI image function {name}"))
}

fn work_method<'a>(file: &'a syn::File, name: &str) -> &'a syn::ImplItemFn {
    file.items
        .iter()
        .find_map(|item| match item {
            Item::Impl(block)
                if matches!(block.self_ty.as_ref(), Type::Path(path)
            if path.path.is_ident("Work")) =>
            {
                block.items.iter().find_map(|item| match item {
                    ImplItem::Fn(method) if method.sig.ident == name => Some(method),
                    _ => None,
                })
            }
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing retained GDI Work method {name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            if let Some(name) = path.path.segments.last() {
                self.0.push(name.ident.to_string());
            }
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

fn is_packet_capture(name: &str) -> bool {
    name.contains("capture") && name.contains("provider_pool_packet")
}

#[derive(Default)]
struct WorkInitializers(Vec<Vec<String>>);

impl<'ast> Visit<'ast> for WorkInitializers {
    fn visit_expr_struct(&mut self, value: &'ast syn::ExprStruct) {
        if value
            .path
            .segments
            .last()
            .is_some_and(|part| part.ident == "Work")
        {
            self.0.push(
                value
                    .fields
                    .iter()
                    .filter_map(|field| match &field.member {
                        Member::Named(name) => Some(name.to_string()),
                        Member::Unnamed(_) => None,
                    })
                    .collect(),
            );
        }
        visit::visit_expr_struct(self, value);
    }
}

#[test]
fn routed_gdi_ingress_records_exact_physical_owner_before_pool_capture() {
    let file = native_file();
    let submit = function(&file, "submit_routed_gdi_image");
    let mut calls = Calls::default();
    calls.visit_item_fn(submit);
    let pushed = calls
        .0
        .iter()
        .position(|name| name == "push")
        .expect("routed GDI work row recorded before any provider packet read");
    let parked = calls
        .0
        .iter()
        .position(|name| name == "park_retained_service")
        .expect("exact physical Call/Reply is parked for deferred capture");
    assert!(
        pushed < parked,
        "durable work ownership precedes the retained service park"
    );
    assert!(calls.0[..pushed].iter().all(|name| !is_packet_capture(name)),
        "a held component lock must not make the root capture or yield before it owns the Call/Reply");
    assert!(
        !calls.0.iter().any(|name| name == "service_request"),
        "Unload must not bypass the retained owner through a synchronous packet recapture"
    );

    let mut work = WorkInitializers::default();
    work.visit_item_fn(submit);
    let fields = work.0.first().expect("exact retained GDI image work row");
    for field in [
        "route", "dispatch", "reply", "token", "source", "packet", "length",
    ] {
        assert!(
            fields.iter().any(|name| name == field),
            "the retained owner must preserve exact {field} for the one-use capture retry"
        );
    }
}

struct CaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for CaptureMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls
            .0
            .iter()
            .any(|name| name.starts_with("try_capture") && name.contains("provider_pool_packet"))
        {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

#[derive(Default)]
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(last) = expression.path.segments.last() {
            self.0.push(last.ident.to_string());
        }
        visit::visit_expr_path(self, expression);
    }
}

fn arm_paths(arm: &syn::Arm) -> Vec<String> {
    let mut paths = Paths::default();
    paths.visit_pat(&arm.pat);
    paths.0
}

#[test]
fn pool_busy_keeps_work_for_one_retry_and_invalid_packet_can_complete() {
    let file = native_file();
    let advance = work_method(&file, "advance");
    let mut captures = CaptureMatches(Vec::new());
    captures.visit_block(&advance.block);
    assert_eq!(
        captures.0.len(),
        1,
        "one typed root packet capture belongs to the retained Work phase"
    );
    let capture = &captures.0[0];
    let busy = capture
        .arms
        .iter()
        .find(|arm| arm_paths(arm).iter().any(|part| part == "BusyNoEffect"))
        .expect("the held component pool lock has an explicit no-effect Busy branch");
    let mut effects = Paths::default();
    effects.visit_expr(&busy.body);
    assert!(
        effects.0.iter().any(|part| part == "Wait"),
        "pre-effect Busy must retain the exact Work and physical Reply for retry"
    );
    assert!(
        !effects
            .0
            .iter()
            .any(|part| part == "ReadyReply" || part == "Finished"),
        "Busy must not turn into a terminal guest result"
    );

    let invalid = capture
        .arms
        .iter()
        .find(|arm| arm_paths(arm).iter().any(|part| part == "InvalidIdentity"))
        .expect("a definitively invalid packet has a separate terminal branch");
    let mut effects = Paths::default();
    effects.visit_expr(&invalid.body);
    assert!(
        effects.0.iter().any(|part| part == "ReadyReply"),
        "a proven invalid packet may complete through the exact retained Reply"
    );

    let redrive = function(&file, "redrive");
    let mut calls = Calls::default();
    calls.visit_item_fn(redrive);
    let mut paths = Paths::default();
    paths.visit_item_fn(redrive);
    assert!(
        calls.0.iter().any(|name| name == "advance")
            && calls.0.iter().any(|name| name == "push")
            && paths.0.iter().any(|part| part == "Wait")
            && paths.0.iter().any(|part| part == "finished"),
        "a Busy Work must remain in the redrive table until a later exact attempt"
    );
}
