//! Raw-input win32k File reads retain one physical Call across provider-pool Busy.
//! Exact capture must precede IRP entry; pending and inline response bytes must
//! publish with one nonblocking attempt before the original Reply is woken.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/file_read.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_async_read.rs");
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
        .filter_map(|item| match item { Item::Impl(item) => Some(item), _ => None })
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
struct GenerationCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for GenerationCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "call_on5_raw")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

#[test]
fn read_call_pins_exact_generation_through_five_word_request() {
    let read = function(COMPONENT, "read");
    let mut calls = Calls::default();
    calls.visit_item_fn(&read);
    let pin = calls.0.iter().position(|name| name == "pin_component_provider_pool_packet_exact")
        .expect("raw-input read must pin the exact pool allocation before Call");
    let invoke = calls.0.iter().position(|name| name == "call_on5_raw")
        .expect("read request needs a fifth word for allocation generation");
    let release = calls.0.iter().position(|name| name == "release_component_provider_pool_packet_exact")
        .expect("the generation pin must outlive the original Call");
    assert!(pin < invoke && invoke < release, "packet pin must span Call and response");
    let mut raw = GenerationCalls::default();
    raw.visit_item_fn(&read);
    let call = raw.0.first().expect("five-word read Call");
    assert_eq!(call.args.len(), 6, "label plus five request words");
    assert!(matches!(call.args.last(), Some(Expr::Path(path))
        if path.path.segments.last().is_some_and(|part| part.ident == "generation")),
        "the fifth request word must identify the pinned allocation generation");
    assert!(!calls.0.iter().any(|name| name == "call_on4_raw"),
        "an address-only read request permits stale capture after allocation reuse");
}

#[test]
fn read_ingress_forwards_generation_and_physical_provider() {
    let service = function(SERVICE, "service_win32k_file_read_request");
    assert!(service.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(name) if name.ident == "generation"))),
        "authenticated ingress must accept the fifth request word");
    let mut calls = Calls::default();
    calls.visit_item_fn(&service);
    assert!(calls.0.iter().any(|name| name == "physical_win32k_provider"),
        "the owner must retain the exact registered physical provider");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_FILE_READ_LABEL")
        .nth(1).expect("raw-input File read pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_FILE_READ_COMPLETION_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "the fifth word and original Reply must reach the deferred service");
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
fn busy_read_keeps_original_owner_without_entering_irp_or_reply() {
    let submit = function(ROOT, "submit");
    let mut calls = Calls::default();
    calls.visit_item_fn(&submit);
    assert!(!calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "synchronous capture can spin root against the calling component");
    let owner = ROOT.split("struct Work {").nth(1).expect("retained read owner")
        .split("\n}").next().unwrap();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet", "generation"] {
        assert!(owner.contains(identity), "read capture owner must retain exact {identity}");
    }
    let publish = ROOT.split("pub(crate) unsafe fn submit(").nth(1).unwrap()
        .split("\nimpl Work {").next().unwrap();
    assert!(publish.find("rows.push(Some(work))").is_some()
        && publish.find("rows.push(Some(work))").unwrap()
            < publish.find("park_retained_service").unwrap(),
        "publish exact owner before the park effect");
    let mut captures = CaptureMatches::default();
    captures.visit_file(&syn::parse_file(ROOT).expect("root read source parses"));
    assert_eq!(captures.0.len(), 1, "one generation-bound capture owns the read packet");
    let busy = captures.0[0].arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("typed BusyNoEffect capture arm");
    let mut effects = Calls::default();
    effects.visit_expr(&busy.body);
    for forbidden in ["dispatch_hosted_file_read_write_irp_result_exact", "wake_service", "submit_captured"] {
        assert!(!effects.0.iter().any(|name| name == forbidden),
            "Busy cannot enter {forbidden} before exact packet capture");
    }
}

#[test]
fn pending_and_inline_read_response_publication_never_spin_root() {
    for name in ["publish_pending", "publish_inline_error"] {
        let mut calls = Calls::default();
        calls.visit_impl_item_fn(&method(ROOT, name));
        let publish = calls.0.iter().position(|call| call == "try_publish_root_provider_pool_packet")
            .unwrap_or_else(|| panic!("{name} must publish with one typed nonblocking attempt"));
        let wake = calls.0.iter().position(|call| call == "wake_service")
            .unwrap_or_else(|| panic!("{name} must eventually wake the original Reply"));
        assert!(publish < wake, "{name} must publish response bytes before Reply");
        assert!(!calls.0.iter().any(|call| call == "publish_provider_pool_packet"),
            "{name} must retain prepared bytes on Busy instead of blocking after an IRP effect");
    }
    assert!(ROOT.contains("packet_prepared") && ROOT.contains("RootPoolError::BusyNoEffect"),
        "Busy publication must preserve the response and avoid replaying an entered read");
}
