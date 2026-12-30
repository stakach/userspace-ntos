//! The ZwMapViewOfSection packet is a suspended win32k component Call. Root
//! must retain its physical owner and Reply before one generation-bound pool
//! attempt; Busy is no map effect and no response.

use syn::{visit::{self, Visit}, Expr, Item};

const COMPONENT: &str = include_str!(
    "../../../components/ntos-executive/src/win32k_subsystem/section_map.rs");
const SERVICE: &str = include_str!(
    "../../../components/ntos-executive/src/service_sec_image.rs");
const ROOT: &str = include_str!(
    "../../../components/ntos-executive/src/provider_section_map_broker.rs");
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
fn map_pins_generation_across_five_word_component_call() {
    let map = function(COMPONENT, "map");
    let mut calls = Calls::default();
    calls.visit_item_fn(&map);
    let pin = calls.0.iter().position(|call|
        call == "pin_component_provider_pool_packet_exact")
        .expect("the map packet needs an exact allocation pin before Call");
    let invoke = calls.0.iter().position(|call| call == "call" || call == "call_on5_raw")
        .expect("the pinned packet must be sent to the Section map service");
    let release = calls.0.iter().position(|call|
        call == "release_component_provider_pool_packet_exact")
        .expect("the pin must outlive the original map Call");
    assert!(pin < invoke && invoke < release,
        "root must be able to retry capture before the component releases its pin");
    assert!(COMPONENT.contains("call_on5_raw")
        && COMPONENT.contains("generation"),
        "OP_MAP must carry the pinned generation in a fifth request word");
    let mut four_word = Calls::default();
    four_word.visit_file(&syn::parse_file(COMPONENT).expect("Section map component parses"));
    assert!(four_word.0.iter().any(|call| call == "call_on4_raw"),
        "PUBLISH, ABORT, and ACK must keep their existing four-word ABI");
    let abort = function(COMPONENT, "abort");
    let mut abort_calls = Calls::default();
    abort_calls.visit_item_fn(&abort);
    assert!(!abort_calls.0.iter().any(|call| call == "pin_component_provider_pool_packet_exact"),
        "dispatch-bound ABORT has no packet to pin");
}

#[test]
fn ingress_forwards_physical_provider_generation_and_original_reply() {
    let service = function(SERVICE, "service_win32k_section_map_request");
    assert!(named_input(&service, "generation"),
        "authenticated map ingress must accept the fifth request word");
    let mut calls = Calls::default();
    calls.visit_item_fn(&service);
    assert!(calls.0.iter().any(|call| call == "physical_win32k_provider"),
        "the retained map owner must identify the registered physical provider");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_SECTION_MAP_LABEL")
        .nth(1).expect("Section map pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_SECTION_UNMAP_LABEL")
        .next().unwrap();
    assert!(branch.contains("msg.m4") && branch.contains("service_wait_yields"),
        "the exact map Call/Reply must survive a deferred Busy capture");
}

#[test]
fn busy_and_wrong_generation_do_not_enter_map_effect() {
    assert!(!ROOT.contains("capture_provider_pool_packet("),
        "the legacy capture spins root while the calling component may own the pool");
    assert!(ROOT.contains("park_retained_service")
        && ROOT.contains("try_capture_root_provider_pool_packet_by_generation"),
        "publish and park the original map owner before one typed pool attempt");
    let park = ROOT.find("park_retained_service").unwrap();
    let capture = ROOT.find("try_capture_root_provider_pool_packet_by_generation").unwrap();
    assert!(park < capture,
        "the physical Call owner must exist before root touches its packet");
    for identity in ["reply", "token", "source", "generation", "packet", "dispatch"] {
        assert!(ROOT.contains(identity), "map capture owner must retain exact {identity}");
    }
    assert!(ROOT.contains("physical_source")
        && ROOT.contains("parked_service_wait_identity"),
        "redrive must fence source and original Reply identity before the map effect");

    let mut captures = TryCaptureMatches::default();
    captures.visit_file(&syn::parse_file(ROOT).expect("Section map broker parses"));
    assert_eq!(captures.0.len(), 1,
        "one generation-bound capture governs the map packet");
    for refusal in ["BusyNoEffect", "InvalidIdentity"] {
        let arm = captures.0[0].arms.iter().find(|arm| {
            let mut paths = Paths::default();
            paths.visit_pat(&arm.pat);
            paths.0.iter().any(|name| name == refusal)
        }).unwrap_or_else(|| panic!("missing typed {refusal} capture refusal"));
        let mut refused = Calls::default();
        refused.visit_expr(&arm.body);
        for forbidden in ["map", "map_provider_section_view", "wake_service"] {
            assert!(!refused.0.iter().any(|call| call == forbidden),
                "{refusal} cannot enter {forbidden} while capture is refused");
        }
        if refusal == "InvalidIdentity" {
            let mut paths = Paths::default();
            paths.visit_expr(&arm.body);
            assert!(paths.0.iter().any(|name| name == "STATUS_INVALID_HANDLE"),
                "a replaced map allocation must produce one invalid-handle Reply");
        }
    }
}

#[derive(Default)]
struct DueCaptureGuard {
    skips_uncertain: bool,
    checks_retry_deadline: bool,
}

impl<'ast> Visit<'ast> for DueCaptureGuard {
    fn visit_expr_unary(&mut self, expression: &'ast syn::ExprUnary) {
        if matches!(&expression.op, syn::UnOp::Not(_))
            && matches!(expression.expr.as_ref(), Expr::Field(field)
                if matches!(&field.member, syn::Member::Named(name) if name == "uncertain"))
        {
            self.skips_uncertain = true;
        }
        visit::visit_expr_unary(self, expression);
    }

    fn visit_expr_binary(&mut self, expression: &'ast syn::ExprBinary) {
        // The row's own deadline: its retry time, or now once its answer was taken (#620).
        let deadline = |value: &Expr| matches!(value, Expr::MethodCall(call)
            if call.method == "deadline");
        let now = |value: &Expr| matches!(value, Expr::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "now"));
        self.checks_retry_deadline |=
            (matches!(&expression.op, syn::BinOp::Le(_))
                && deadline(&expression.left) && now(&expression.right))
            || (matches!(&expression.op, syn::BinOp::Ge(_))
                && now(&expression.left) && deadline(&expression.right));
        visit::visit_expr_binary(self, expression);
    }
}

#[test]
fn redrive_skips_delayed_or_uncertain_rows_before_selecting_ready_owner() {
    let redrive = function(ROOT, "redrive");
    let statements = &redrive.block.stmts;
    let now_index = statements.iter().position(|statement| matches!(statement,
        syn::Stmt::Local(local) if matches!(&local.pat, syn::Pat::Ident(ident)
            if ident.ident == "now")))
        .expect("capture redrive needs one now snapshot before row selection");
    let selection_index = statements.iter().position(|statement| {
        let mut calls = Calls::default();
        calls.visit_stmt(statement);
        calls.0.iter().any(|call| call == "find_map")
    }).expect("capture redrive must select one retained row");
    assert!(now_index < selection_index,
        "a delayed first row must not be taken before the readiness snapshot");
    let mut calls = Calls::default();
    calls.visit_item_fn(&redrive);
    assert_eq!(calls.0.iter().filter(|call| *call == "monotonic_time_100ns").count(), 1,
        "selection and advance must use the same clock snapshot");
    let mut guard = DueCaptureGuard::default();
    guard.visit_stmt(&statements[selection_index]);
    assert!(guard.skips_uncertain && guard.checks_retry_deadline,
        "the selector must skip uncertain and not-yet-due rows so a later ready owner progresses");
}
