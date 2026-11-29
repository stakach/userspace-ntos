//! A source IRP's Pending announcement is a retained Call. A component may hold the
//! physical provider pool lock when the root receives it, so packet capture must be
//! a generation-bound, no-effect retry before the one-use arm and Reply ACK.

use syn::{visit::{self, Visit}, Expr, ImplItem, Item, ReturnType, Type};

const ROOT: &str = include_str!("../../../components/ntos-executive/src/driver_launch.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const COMPONENT: &str = include_str!("../../../components/ntos-executive/src/win32k_source_irp_call.rs");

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

#[test]
fn source_armed_ingress_retains_physical_reply_before_any_pool_capture() {
    let root = function(ROOT, "service_win32k_source_armed");
    let mut calls = Calls::default();
    calls.visit_item_fn(&root);
    assert!(!calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "source-armed ingress synchronously waits on a component-held pool lock before owning its Call/Reply");

    let service = function(SERVICE, "service_win32k_source_armed_request");
    assert!(matches!(service.sig.output, ReturnType::Type(_, result)
        if matches!(&*result, Type::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "Option"))),
        "authenticated source-armed ingress must allow a retained Reply instead of forcing an immediate status");
    let branch = PUMP.split("W32_SOURCE_ARMED_LABEL").nth(1)
        .expect("source-armed pump branch").split("W32_GUI_CLIENT_INFO_LABEL").next().unwrap();
    assert!(branch.contains("if let Some(status)") && branch.contains("service_wait_yields"),
        "the source-armed pump must reply once on Ready and yield with the retained Reply on Deferred");
}

#[derive(Default)]
struct RawCalls(Vec<syn::ExprCall>);

impl<'ast> Visit<'ast> for RawCalls {
    fn visit_expr_call(&mut self, call: &'ast syn::ExprCall) {
        if matches!(call.func.as_ref(), Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "call_on4_raw")) {
            self.0.push(call.clone());
        }
        visit::visit_expr_call(self, call);
    }
}

#[test]
fn source_armed_call_sends_the_pinned_packet_allocation_generation() {
    let announce = function(COMPONENT, "announce_pending");
    let mut calls = RawCalls::default();
    calls.visit_item_fn(&announce);
    let call = calls.0.first().expect("source-armed Call");
    let generation = call.args.iter().nth(3).expect("fourth IPC word is packet generation");
    assert!(!matches!(generation, Expr::Lit(literal)
        if matches!(&literal.lit, syn::Lit::Int(value) if matches!(value.base10_parse::<u64>(), Ok(0)))),
        "the retained capture must authenticate the pinned packet allocation generation, not just its reusable address");

    let request = SERVICE.split("pub(crate) unsafe fn service_win32k_source_armed_request")
        .nth(1).expect("authenticated source-armed request")
        .split("pub(crate) unsafe fn service_win32k_file_query_delivered")
        .next().unwrap();
    assert!(!request.contains("if spare != [0; 2]"),
        "source-armed service must accept and verify the packet generation word");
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
    fn visit_expr_path(&mut self, expression: &'ast syn::ExprPath) {
        if let Some(name) = expression.path.segments.last() {
            self.0.push(name.ident.to_string());
        }
        visit::visit_expr_path(self, expression);
    }
}

#[test]
fn source_armed_busy_is_a_retained_no_effect_phase_with_one_ack() {
    let source_dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../components/ntos-executive/src");
    let source = std::fs::read_dir(source_dir).expect("native component source")
        .filter_map(Result::ok)
        .filter(|entry| entry.path().extension().is_some_and(|extension| extension == "rs"))
        .filter_map(|entry| std::fs::read_to_string(entry.path()).ok())
        .find(|source| source.contains("try_capture_root_provider_pool_packet_by_generation")
            && source.contains("PendingArmedIdentity")
            && source.contains("park_retained_service"))
        .expect("source-armed owner parks exact route, dispatch and Reply before generation-bound capture");
    for required in ["route", "dispatch", "reply", "generation", "BusyNoEffect", "arm_win32k_source_pending",
        "wake_service", "reconcile_retained_service_reply"] {
        assert!(source.contains(required),
            "retained source-armed owner needs {required} for Busy retry, one-use arm and one ACK");
    }
    let file = syn::parse_file(&source).expect("retained source-armed owner parses");
    let mut owner_calls = Calls::default();
    owner_calls.visit_file(&file);
    assert_eq!(owner_calls.0.iter().filter(|name| *name == "wake_service").count(), 1,
        "one retained source-armed owner must have exactly one ordinary Reply send path");
    let mut matches = CaptureMatches::default();
    matches.visit_file(&file);
    assert_eq!(matches.0.len(), 1,
        "one generation-bound capture phase must own the exact source-armed packet");
    let busy = matches.0[0].arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("held pool lock has a typed Busy no-effect branch");
    let mut busy_calls = Calls::default();
    busy_calls.visit_expr(&busy.body);
    assert!(!busy_calls.0.iter().any(|name| name == "arm_win32k_source_pending" || name == "arm_pending"
        || name == "wake_service"),
        "Busy must retain the Call/Reply and perform neither source arming nor ACK");
}

#[test]
fn retained_arming_refuses_a_replaced_provider_before_pool_capture() {
    let file = syn::parse_file(include_str!(
        "../../../components/ntos-executive/src/hosted_kernel_win32k_source_armed.rs"
    )).expect("retained source-armed worker parses");
    let advance = file.items.iter().find_map(|item| match item {
        Item::Impl(block) if matches!(block.self_ty.as_ref(), Type::Path(path)
            if path.path.is_ident("Work")) => block.items.iter().find_map(|item| match item {
                ImplItem::Fn(method) if method.sig.ident == "advance" => Some(method),
                _ => None,
            }),
        _ => None,
    }).expect("retained arming advance");
    let mut calls = Calls::default();
    calls.visit_impl_item_fn(advance);
    let current = calls.0.iter().position(|name| name == "win32k_provider_domain_is_current")
        .expect("saved provider generation must remain current before dereferencing its packet");
    let capture = calls.0.iter().position(|name|
        name == "try_capture_root_provider_pool_packet_by_generation")
        .expect("one generation-bound root capture");
    assert!(current < capture,
        "replacement provider pool must not authorize a stale retained route's packet");
}

#[test]
fn source_armed_admission_binds_the_physical_provider_before_parking() {
    let request = function(SERVICE, "service_win32k_source_armed_request");
    let mut calls = Calls::default();
    calls.visit_item_fn(&request);
    let provider = calls.0.iter().position(|name| name == "physical_win32k_provider")
        .expect("source-armed ingress must authenticate the exact current physical provider");
    let parked = calls.0.iter().position(|name| name == "service_win32k_source_armed")
        .expect("authenticated source-armed work submission");
    assert!(provider < parked,
        "a stale route must not park a Call against a replacement provider pool");
}
