//! The win32k subject ASSIGN packet belongs to one retained Call. A component may
//! hold the shared provider-pool lock while root enters the service, so Busy must
//! preserve the exact packet generation, Reply, and subject lease without assigning
//! security or sending a response. An entered assignment is never replayed.

use syn::{visit::{self, Visit}, Expr, Item, ReturnType, Type};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/object_security.rs");
const INGRESS: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const SUBJECT: &str = include_str!(
    "../../../components/ntos-executive/src/provider_win32k_subject.rs");
const PUMP: &str = include_str!(
    "../../../components/ntos-executive/src/spawn_hosts.rs");

fn function(source: &str, name: &str) -> syn::ItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .find_map(|item| match item {
            Item::Fn(function) if function.sig.ident == name => Some(function),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native function {name}"))
}

#[derive(Default)]
struct Calls(Vec<String>);

impl<'ast> Visit<'ast> for Calls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if let Expr::Path(path) = call.func.as_ref() {
            self.0.push(path.path.segments.last().unwrap().ident.to_string());
        }
        visit::visit_expr_call(self, call);
    }

    fn visit_expr_method_call(&mut self, call: &'ast syn::ExprMethodCall) {
        self.0.push(call.method.to_string());
        visit::visit_expr_method_call(self, call);
    }
}

#[test]
fn subject_assign_call_pins_and_sends_its_allocation_generation() {
    let assign = function(COMPONENT, "assign_from_descriptors");
    let mut calls = Calls::default();
    calls.visit_item_fn(&assign);
    let pin = calls.0.iter().position(|name| name == "pin_component_provider_pool_packet_exact")
        .expect("ASSIGN must pin the exact allocation before its Call");
    let call = calls.0.iter().position(|name| name == "call_on5_raw")
        .expect("ASSIGN needs the fifth request word for packet generation");
    let release = calls.0.iter().position(|name|
        name == "release_component_provider_pool_packet_exact")
        .expect("ASSIGN must release its pin only after the Call returns");
    assert!(pin < call && call < release, "the packet pin spans the complete Call");
    assert!(!calls.0.iter().any(|name| name == "call_on4_raw"),
        "ASSIGN may not send an address without allocation generation");
}

#[test]
fn subject_assign_ingress_may_defer_its_exact_reply() {
    let service = function(INGRESS, "service_win32k_subject_request");
    assert!(matches!(&service.sig.output, ReturnType::Type(_, result)
        if matches!(result.as_ref(), Type::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "Option"))),
        "an authenticated ASSIGN must be able to retain the original Reply on Busy");
    let mut calls = Calls::default();
    calls.visit_item_fn(&service);
    assert!(calls.0.iter().any(|name| name == "physical_win32k_provider"),
        "a retained pool packet needs the exact registered provider source");
    let branch = PUMP.split("W32_SUBJECT_LABEL").nth(1)
        .expect("subject pump branch").split("W32_EVENT_LABEL").next().unwrap();
    assert!(branch.contains("if let Some(") && branch.contains("service_wait_yields"),
        "the pump must send a Ready Reply once or yield with that Reply retained");
    assert!(!SUBJECT.contains("capture_provider_pool_packet("),
        "synchronous ASSIGN capture can spin root before the Call has an owner");
}

#[derive(Default)]
struct CaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for CaptureMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|name| name == "try_capture_root_provider_pool_packet_by_generation") {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

#[derive(Default)]
struct Paths(Vec<String>);

impl<'ast> Visit<'ast> for Paths {
    fn visit_path(&mut self, path: &'ast syn::Path) {
        if let Some(segment) = path.segments.last() {
            self.0.push(segment.ident.to_string());
        }
        visit::visit_path(self, path);
    }
}

#[test]
fn busy_and_wrong_generation_never_enter_assignment_or_reply() {
    let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let owner = std::fs::read_dir(source_dir).expect("native executive sources")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|extension| extension == "rs"))
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .find(|source| source.contains("try_capture_root_provider_pool_packet_by_generation")
            && source.contains("object_security::assign")
            && source.contains("park_retained_service"))
        .expect("retained subject ASSIGN owner must publish its Call before pool capture");
    for identity in ["route", "dispatch", "reply", "token", "source", "packet", "generation"] {
        assert!(owner.contains(identity), "subject ASSIGN must retain exact {identity}");
    }
    let publish = owner.find("park_retained_service").unwrap();
    let capture = owner.find("try_capture_root_provider_pool_packet_by_generation").unwrap();
    assert!(publish < capture, "the original Call must be parked before root touches the pool");
    let file = syn::parse_file(&owner).expect("subject ASSIGN owner parses");
    let mut matches = CaptureMatches::default();
    matches.visit_file(&file);
    assert_eq!(matches.0.len(), 1, "one generation-bound capture owns this packet");
    for refusal in ["BusyNoEffect", "InvalidIdentity"] {
        let arm = matches.0[0].arms.iter().find(|arm| {
            let mut paths = Paths::default();
            paths.visit_pat(&arm.pat);
            paths.0.iter().any(|name| name == refusal)
        }).unwrap_or_else(|| panic!("missing typed {refusal} capture refusal"));
        let mut calls = Calls::default();
        calls.visit_expr(&arm.body);
        assert!(!calls.0.iter().any(|name| name == "assign"),
            "{refusal} cannot enter subject assignment");
        if refusal == "BusyNoEffect" {
            assert!(!calls.0.iter().any(|name| name == "wake_service"),
                "Busy is no effect: retain the original Reply without sending");
        }
    }
    assert!(owner.contains("reconcile_retained_service_reply"),
        "one exact Reply acknowledgement retires the subject ASSIGN owner");
    assert!(owner.contains("entered_effect") || owner.contains("AssignmentEntered"),
        "mark assignment entered before its native effect so uncertainty cannot replay it");
}
