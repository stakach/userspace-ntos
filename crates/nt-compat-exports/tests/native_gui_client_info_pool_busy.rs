//! GUI client-info copyout keeps the provider's pinned packet and the physical
//! Call/Reply until one exact, generation-bound capture and one copyout finish.

use syn::{visit::{self, Visit}, Expr, Item, ReturnType, Type};

const COPYOUT: &str = include_str!("../../../components/ntos-executive/src/hosted_gui_client_info.rs");
const SERVICE: &str = include_str!("../../../components/ntos-executive/src/service_sec_image.rs");
const PUMP: &str = include_str!("../../../components/ntos-executive/src/spawn_hosts.rs");
const COMPONENT: &str = include_str!("../../../components/ntos-executive/src/win32k_subsystem.rs");
const NESTED: &str = include_str!("../../../components/ntos-executive/src/nested_restore_owner.rs");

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
fn gui_copyout_ingress_defers_before_touching_a_busy_provider_pool() {
    let copyout = function(COPYOUT, "service");
    let mut calls = Calls::default();
    calls.visit_item_fn(&copyout);
    assert!(!calls.0.iter().any(|name| name == "capture_provider_pool_packet"),
        "GUI copyout synchronously waits on a component-held pool lock before retaining its physical Reply");

    let wrapper = function(SERVICE, "service_win32k_gui_client_info");
    assert!(matches!(&wrapper.sig.output, ReturnType::Type(_, result)
        if matches!(result.as_ref(), Type::Path(path)
            if path.path.segments.last().is_some_and(|part| part.ident == "Result"))),
        "authenticated GUI copyout must return typed Pending or Ready while retaining its Reply");
    let branch = PUMP.split("} else if label == crate::win32k_subsystem::W32_GUI_CLIENT_INFO_LABEL")
        .nth(1).expect("GUI client-info pump branch")
        .split("} else if label == crate::win32k_subsystem::W32_FILE_QUERY_DELIVERED_LABEL")
        .next().unwrap();
    assert!(branch.contains("gui_copyout_pending = Some(pending)")
        && branch.contains("gui_copyout_reply = Some(reply)"),
        "Busy must retain the exact physical Reply; only a ready copyout may enter the GUI Reply handoff");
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
fn gui_copyout_call_supplies_the_pinned_packet_generation() {
    let publish = function(COMPONENT, "publish_gui_client_info_for_dispatch");
    let mut calls = RawCalls::default();
    calls.visit_item_fn(&publish);
    let call = calls.0.first().expect("GUI client-info Call");
    let generation = call.args.iter().nth(3).expect("fourth IPC word carries allocation generation");
    assert!(!matches!(generation, Expr::Lit(literal)
        if matches!(&literal.lit, syn::Lit::Int(value)
            if matches!(value.base10_parse::<u64>(), Ok(0)))),
        "an address alone cannot authenticate the provider's pinned copyout packet after a Busy retry");

    assert!(!COPYOUT.contains("if reserved0 != 0\n        || reserved1 != 0"),
        "GUI ingress must accept and validate the generation word rather than requiring both spare words to be zero");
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
fn gui_pool_busy_has_no_copyout_effect_and_entered_reply_is_reconciled() {
    let file = syn::parse_file(PUMP).expect("native pump source parses");
    let owns_identity = file.items.iter().filter_map(|item| match item {
        Item::Struct(item) if item.ident == "GuiCopyoutPending" => Some(item),
        _ => None,
    }).any(|item| {
        let fields: Vec<_> = item.fields.iter().filter_map(|field| field.ident.as_ref())
            .map(ToString::to_string).collect();
        ["route", "dispatch", "reply_cap", "generation", "packet",
            "physical_source", "capture_state"].iter()
            .all(|name| fields.iter().any(|field| field == name))
    });
    assert!(owns_identity,
        "one retained GUI owner must bind route, dispatch, Reply, packet and allocation generation");
    let mut captures = CaptureMatches::default();
    captures.visit_file(&syn::parse_file(COPYOUT).expect("native GUI copyout source parses"));
    assert_eq!(captures.0.len(), 1, "GUI owner needs one typed generation-bound capture phase");
    let busy = captures.0[0].arms.iter().find(|arm| {
        let mut paths = Paths::default();
        paths.visit_pat(&arm.pat);
        paths.0.iter().any(|name| name == "BusyNoEffect")
    }).expect("held pool lock has a no-effect Busy branch");
    let mut busy_calls = Calls::default();
    busy_calls.visit_expr(&busy.body);
    assert!(!busy_calls.0.iter().any(|name| matches!(name.as_str(),
        "map_win32k_user_heap_into_client" | "write_volatile" | "wake_service" | "reply_on")),
        "Busy must retain the Call/Reply without mapping the heap, writing TEB fields or sending ACK");
    assert!(COPYOUT.contains("physical_win32k_provider")
        && PUMP.contains("Some(pending.physical_source)"),
        "capture and retry must bind the same physical provider source to the Call");
    assert!(COPYOUT.contains("RootPoolError::Indeterminate")
        && COPYOUT.contains("retained(spawn_hosts::GuiCopyoutCaptureState::Indeterminate)")
        && PUMP.contains("pending.capture_state != GuiCopyoutCaptureState::BusyNoEffect")
        && NESTED.contains("copyout.capture_state == crate::spawn_hosts::GuiCopyoutCaptureState::Indeterminate"),
        "uncertain pool capture must fence the original Reply, not send an invalid status or retry");
    assert!(PUMP.contains("pump.gui_copyout_pending = None")
        && PUMP.contains("pump.gui_copyout_reply = Some")
        && PUMP.contains("if *effect_entered"),
        "once copyout has entered, the exact retained pump must advance to Ready without recapturing the packet");
}
