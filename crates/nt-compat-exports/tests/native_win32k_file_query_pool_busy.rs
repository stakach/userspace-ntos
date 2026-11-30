//! A win32k File information or directory query can reach root while another
//! suspended component lane owns the physical provider-pool lock. The exact
//! packet and Reply must survive Busy before I/O and again at terminal publish.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/file_query.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const DRIVER: &str = include_str!(
    "../../../components/ntos-executive/src/driver_launch.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_file_read_query.rs");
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

fn method(source: &str, name: &str) -> syn::ImplItemFn {
    syn::parse_file(source).expect("native source parses").items.into_iter()
        .filter_map(|item| match item {
            Item::Impl(item) if matches!(item.self_ty.as_ref(), syn::Type::Path(path)
                if path.path.segments.last().is_some_and(|part| part.ident == "Work")) => Some(item),
            _ => None,
        })
        .flat_map(|item| item.items)
        .find_map(|item| match item {
            ImplItem::Fn(method) if method.sig.ident == name => Some(method),
            _ => None,
        })
        .unwrap_or_else(|| panic!("missing native method {name}"))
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

#[derive(Default)]
struct FiveWordCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for FiveWordCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "call_on5_raw")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

#[derive(Default)]
struct TryCaptureMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for TryCaptureMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|call|
            call == "try_capture_root_provider_pool_packet_by_generation") {
            self.0.push(expression.clone());
        }
        visit::visit_expr_match(self, expression);
    }
}

#[derive(Default)]
struct TryPublishMatches(Vec<syn::ExprMatch>);

impl<'ast> Visit<'ast> for TryPublishMatches {
    fn visit_expr_match(&mut self, expression: &'ast syn::ExprMatch) {
        let mut calls = Calls::default();
        calls.visit_expr(&expression.expr);
        if calls.0.iter().any(|call| call == "try_publish_root_provider_pool_packet") {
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

fn named_input(function: &syn::ItemFn, name: &str) -> bool {
    function.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(ident) if ident.ident == name)))
}

#[test]
fn information_and_directory_query_calls_pin_one_exact_generation() {
    for name in ["query_information_expected", "query_directory"] {
        let body = function(COMPONENT, name);
        let mut calls = Calls::default();
        calls.visit_item_fn(&body);
        let pin = calls.0.iter().position(|call|
            call == "pin_component_provider_pool_packet_exact")
            .unwrap_or_else(|| panic!("{name} must pin its packet generation before Call"));
        let invoke = calls.0.iter().position(|call| call == "call_on5_raw")
            .unwrap_or_else(|| panic!("{name} must send five request words"));
        let release = calls.0.iter().position(|call|
            call == "release_component_provider_pool_packet_exact")
            .unwrap_or_else(|| panic!("{name} must release its pin after Call"));
        assert!(pin < invoke && invoke < release,
            "{name} must keep its exact allocation pinned across the Call");
        assert!(!calls.0.iter().any(|call| call == "call_on4_raw"),
            "{name} cannot authorize delayed root capture with an address alone");
        let mut raw = FiveWordCalls::default();
        raw.visit_item_fn(&body);
        let call = raw.0.first().expect("five-word File query Call");
        assert_eq!(call.args.len(), 6, "label plus five request words");
        assert!(matches!(call.args.last(), Some(Expr::Path(path))
            if path.path.segments.last().is_some_and(|part| part.ident == "generation")),
            "the fifth word must carry the pinned allocation generation");
    }
}

#[test]
fn ingress_keeps_physical_owner_and_original_reply_for_busy_capture() {
    let service = function(SERVICE, "service_win32k_file_query_request");
    assert!(named_input(&service, "generation"),
        "authenticated File query ingress must forward the fifth word");
    let mut calls = Calls::default();
    calls.visit_item_fn(&service);
    assert!(calls.0.iter().any(|call| call == "physical_win32k_provider"),
        "the retained query must identify its registered physical provider");
    let bridge = function(DRIVER, "service_win32k_file_query");
    assert!(named_input(&bridge, "generation"),
        "the driver bridge must preserve the exact allocation generation");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_FILE_QUERY_LABEL")
        .nth(1).expect("File query pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_FILE_READ_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "the fifth word and original Reply must reach a deferred root owner");
}

#[test]
fn busy_capture_cannot_enter_query_irp_or_send_reply() {
    let submit = function(ROOT, "submit_win32k");
    for identity in ["route", "dispatch", "reply", "source", "generation"] {
        assert!(named_input(&submit, identity),
            "root submission must receive exact {identity} before packet capture");
    }
    let mut calls = Calls::default();
    calls.visit_item_fn(&submit);
    assert!(!calls.0.iter().any(|call| call == "capture_provider_pool_packet"),
        "synchronous capture can spin root against a suspended component holder");
    assert!(calls.0.iter().any(|call| call == "park_retained_service"),
        "root must own the original Call/Reply before trying the pool");
    assert!(ROOT.contains("try_capture_root_provider_pool_packet_by_generation")
        && ROOT.contains("RootPoolError::BusyNoEffect"),
        "one generation-bound try-capture must retain Busy without an I/O or Reply effect");
    let capture = ROOT.find("try_capture_root_provider_pool_packet_by_generation").unwrap();
    let park = ROOT.find("park_retained_service").unwrap();
    assert!(park < capture,
        "publish and park the exact Call owner before the first shared-pool attempt");
    let owner = ROOT.split("struct Work {").nth(1).expect("retained File query Work")
        .split("\n}").next().unwrap();
    for identity in ["route", "dispatch", "reply", "token"] {
        assert!(owner.contains(identity), "File query Work must retain exact {identity}");
    }
    assert!(ROOT.contains("packet") && ROOT.contains("generation")
        && ROOT.contains("source"),
        "the pre-capture owner must retain packet, generation, and physical source");
    let mut captures = TryCaptureMatches::default();
    captures.visit_file(&syn::parse_file(ROOT).expect("root File query source parses"));
    assert_eq!(captures.0.len(), 1,
        "one typed exact-generation capture must govern both query forms");
    let busy = captures.0[0].arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("typed BusyNoEffect capture arm");
    let mut busy_calls = Calls::default();
    busy_calls.visit_expr(&busy.body);
    for forbidden in ["submit_captured", "dispatch_hosted_file_read_write_irp_result_exact",
        "wake_service"] {
        assert!(!busy_calls.0.iter().any(|call| call == forbidden),
            "Busy capture cannot enter {forbidden}");
    }
}

#[test]
fn terminal_query_publication_retains_reply_until_one_try_succeeds() {
    let advance = method(ROOT, "advance");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    assert!(calls.0.iter().any(|call| call == "try_publish_root_provider_pool_packet"),
        "query and directory terminal bytes need a one-attempt root publication");
    assert!(!calls.0.iter().any(|call| call == "publish_provider_pool_packet"),
        "blocking publication after an entered IRP can stall root permanently");
    let mut publishes = TryPublishMatches::default();
    publishes.visit_impl_item_fn(&advance);
    assert_eq!(publishes.0.len(), 1,
        "query and directory should share one terminal publication path");
    let busy = publishes.0[0].arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("typed BusyNoEffect publication arm");
    let mut busy_calls = Calls::default();
    busy_calls.visit_expr(&busy.body);
    for forbidden in ["wake_service", "dispatch_hosted_file_read_write_irp_result_exact",
        "acknowledge_completed_irp"] {
        assert!(!busy_calls.0.iter().any(|call| call == forbidden),
            "Busy publication must retain the entered terminal without {forbidden}");
    }
    assert!(ROOT.contains("terminal") && ROOT.contains("reply_entered"),
        "retry must retain the terminal and original Reply until completion bytes publish");
}
