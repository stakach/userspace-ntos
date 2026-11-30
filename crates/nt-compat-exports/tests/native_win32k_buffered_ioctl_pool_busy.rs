//! A buffered win32k IOCTL can arrive while its component holds the shared pool lock.
//! Busy must leave the original Call and Reply owned, before any device effect; an
//! inline terminal reached after that effect must also wait for a nonblocking publish.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/file_ioctl.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/hosted_kernel_win32k_buffered_ioctl.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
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
fn component_pins_exact_generation_across_five_word_ioctl_call() {
    let body = function(COMPONENT, "device_io_control_file");
    let mut calls = Calls::default();
    calls.visit_item_fn(&body);
    let pin = calls.0.iter().position(|call| call == "pin_component_provider_pool_packet_exact")
        .expect("IOCTL packet must be pinned by allocation generation before Call");
    let invoke = calls.0.iter().position(|call| call == "call_on5_raw")
        .expect("fifth IOCTL request word carries the exact allocation generation");
    let release = calls.0.iter().position(|call| call == "release_component_provider_pool_packet_exact")
        .expect("the exact packet pin must outlive the provider Call");
    assert!(pin < invoke && invoke < release, "the pin must span the original Call");
    assert!(!calls.0.iter().any(|call| call == "call_on4_raw"),
        "an address and length alone cannot authorize a delayed capture");
    let mut raw = GenerationCalls::default();
    raw.visit_item_fn(&body);
    let call = raw.0.first().expect("five-word buffered IOCTL Call");
    assert_eq!(call.args.len(), 6, "label plus five request words");
    assert!(matches!(call.args.last(), Some(Expr::Path(path))
        if path.path.segments.last().is_some_and(|part| part.ident == "generation")),
        "the fifth request word must be the allocation generation");

    let service = function(SERVICE, "service_win32k_file_ioctl_request");
    assert!(service.sig.inputs.iter().any(|input| matches!(input, syn::FnArg::Typed(arg)
        if matches!(arg.pat.as_ref(), syn::Pat::Ident(name) if name.ident == "generation"))),
        "authenticated ingress must forward the pinned generation");
    let pump = PUMP.split("W32_FILE_IOCTL_LABEL").nth(1).expect("IOCTL pump branch")
        .split("W32_FILE_IOCTL_COMPLETION_LABEL").next().unwrap();
    assert!(pump.contains("service_wait_yields"),
        "deferred IOCTL must preserve the original Reply");
}

#[test]
fn root_publishes_exact_owner_before_one_attempt_capture() {
    let submit = function(ROOT, "submit");
    let mut calls = Calls::default();
    calls.visit_item_fn(&submit);
    assert!(!calls.0.iter().any(|call| call == "capture_provider_pool_packet"),
        "synchronous capture can spin against the calling component before ownership exists");
    let owner = ROOT.split("struct Work {").nth(1).expect("retained IOCTL owner")
        .split("\n}").next().unwrap();
    for identity in ["route", "dispatch", "reply", "token", "source", "packet", "generation"] {
        assert!(owner.contains(identity), "IOCTL owner must retain exact {identity}");
    }
    let publish = ROOT.split("pub(crate) unsafe fn submit(").nth(1).unwrap()
        .split("\nimpl Work {").next().unwrap();
    assert!(publish.find("rows.push(Some(work))").is_some()
        && publish.find("rows.push(Some(work))").unwrap()
            < publish.find("park_retained_service").unwrap(),
        "publish the Call owner before the park effect");
    let advance = method(ROOT, "advance");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&advance);
    assert!(calls.0.iter().any(|call|
        call == "try_capture_root_provider_pool_packet_by_generation"),
        "redrive must capture the exact allocation with one nonblocking attempt");
    assert!(ROOT.contains("RootPoolError::BusyNoEffect"),
        "Busy is a retained pre-effect state, never an inline NT error");
}

#[test]
fn entered_inline_terminal_waits_for_nonblocking_packet_publication() {
    let inline = method(ROOT, "publish_inline_error");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(&inline);
    let publish = calls.0.iter().position(|call| call == "try_publish_root_provider_pool_packet")
        .expect("inline response publication must use one nonblocking pool attempt");
    let wake = calls.0.iter().position(|call| call == "wake_service")
        .expect("inline response must eventually wake the exact retained Reply");
    assert!(publish < wake, "the response bytes must publish before Reply");
    assert!(!calls.0.iter().any(|call| call == "publish_provider_pool_packet"),
        "blocking after an entered device effect can stall root against the component");
    assert!(ROOT.contains("RootPoolError::BusyNoEffect")
        && ROOT.contains("packet_prepared"),
        "Busy must retain prepared response bytes for retry without replaying the device effect");
}
